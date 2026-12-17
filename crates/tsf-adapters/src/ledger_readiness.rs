//! SQL graduation gate (`tsf ctl project readiness`), `project_rollups` atomic mutations,
//! daily scheduled-run budget counters, `runs_fts` Layer-2 similarity lookup, and `Retro`
//! recurring defect/flake candidate queries on [`RunsLedger`] (`#50`, Spec §1.6, §2.1 #7/#11,
//! §2.2 #3, §3.4 Rungs 1–3).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tsf_policy::evidence::FLAKE_SIGHTING_BLOCK_SCHEMA;
use tsf_policy::readiness::{
    AUTONOMY_CIRCUIT_BREAKER_WINDOW, ProjectReadinessMetrics, RetroFindingCandidate,
    RetroFindingSource,
};

use crate::ledger::{LedgerError, ProjectRollupRow, RunsLedger};

/// Maximum trailing outcome window evaluated for clean human-merge acceptance (`20`, Spec §3.4).
pub const MAX_ROLLING_OUTCOMES_WINDOW: usize = 20;

/// Maximum structured entries retained in `project_rollups.rolling_outcomes_json` (`Spec §1.6`).
const MAX_ROLLING_HISTORY_ENTRIES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RollingRollupEntry {
    DeliveryMerged {
        workitem_id: String,
        pr_number: u64,
        clean_human_merge: bool,
        at_ms: i64,
    },
    AutonomyFailure {
        workitem_id: String,
        thread_id: String,
        epoch_id: u32,
        fault_code: String,
        #[serde(default)]
        detail: String,
        at_ms: i64,
    },
    HumanRevert {
        #[serde(default)]
        commit_sha: Option<String>,
        at_ms: i64,
    },
    HumanPrIntervention {
        workitem_id: String,
        reason: String,
        at_ms: i64,
    },
}

impl RunsLedger {
    /// Atomically record a merged `Delivery` PR strictly in `project_rollups.rolling_outcomes_json`
    /// and `runs.landed_at_ms` (without emitting non-spec `events.block_schema` rows, Spec §1.6):
    /// - increments `project_rollups.merged_delivery_prs` by `1` (deduplicated per `workitem_id`),
    /// - appends `DeliveryMerged` to `project_rollups.rolling_outcomes_json`, and
    /// - stamps `runs.landed_at_ms = COALESCE(landed_at_ms, merged_at_ms)` on `workitem_id`.
    pub fn record_merged_delivery_pr(
        &self,
        project_id: &str,
        workitem_id: &str,
        pr_number: u64,
        clean_human_merge: bool,
        merged_at_ms: i64,
    ) -> Result<ProjectRollupRow, LedgerError> {
        let tx = self.conn.unchecked_transaction()?;
        let existing = query_rollup_in_tx(&tx, project_id)?;
        let mut entries = parse_rolling_entries(
            existing
                .as_ref()
                .map(|r| r.rolling_outcomes_json.as_str())
                .unwrap_or("[]"),
        );

        let already_recorded = entries.iter().any(|e| {
            matches!(
                e,
                RollingRollupEntry::DeliveryMerged {
                    workitem_id: wi,
                    ..
                } if !workitem_id.is_empty() && wi == workitem_id
            )
        });
        if already_recorded {
            tx.execute(
                "UPDATE runs
                 SET landed_at_ms = COALESCE(landed_at_ms, ?3)
                 WHERE project_id = ?1 AND workitem_id = ?2",
                params![project_id, workitem_id, merged_at_ms],
            )?;
            let row = existing.unwrap_or(ProjectRollupRow {
                project_id: project_id.to_string(),
                merged_delivery_prs: 1,
                retro_watermark_pr_count: 0,
                last_post_merge_break_at_ms: None,
                last_human_revert_at_ms: None,
                rolling_outcomes_json: serialize_rolling_entries(&entries),
            });
            tx.commit()?;
            return Ok(row);
        }

        let had_recorded_intervention = entries.iter().any(|e| {
            matches!(
                e,
                RollingRollupEntry::HumanPrIntervention {
                    workitem_id: wi,
                    ..
                } if !workitem_id.is_empty() && wi == workitem_id
            )
        });
        let effective_clean = clean_human_merge && !had_recorded_intervention;

        push_rolling_entry(
            &mut entries,
            RollingRollupEntry::DeliveryMerged {
                workitem_id: workitem_id.to_string(),
                pr_number,
                clean_human_merge: effective_clean,
                at_ms: merged_at_ms,
            },
        );
        let rolling_json = serialize_rolling_entries(&entries);

        let updated = match existing {
            Some(prev) => ProjectRollupRow {
                project_id: project_id.to_string(),
                merged_delivery_prs: prev.merged_delivery_prs.saturating_add(1),
                retro_watermark_pr_count: prev.retro_watermark_pr_count,
                last_post_merge_break_at_ms: prev.last_post_merge_break_at_ms,
                last_human_revert_at_ms: prev.last_human_revert_at_ms,
                rolling_outcomes_json: rolling_json,
            },
            None => ProjectRollupRow {
                project_id: project_id.to_string(),
                merged_delivery_prs: 1,
                retro_watermark_pr_count: 0,
                last_post_merge_break_at_ms: None,
                last_human_revert_at_ms: None,
                rolling_outcomes_json: rolling_json,
            },
        };

        upsert_rollup_in_tx(&tx, &updated)?;
        tx.execute(
            "UPDATE runs
             SET landed_at_ms = COALESCE(landed_at_ms, ?3)
             WHERE project_id = ?1 AND workitem_id = ?2",
            params![project_id, workitem_id, merged_at_ms],
        )?;

        tx.commit()?;
        Ok(updated)
    }

    /// Record a human `changes_requested` review, `/tsf rework`, or manual fixup commit on a
    /// `Delivery` Work item in `project_rollups.rolling_outcomes_json` so its eventual merge is
    /// classified with `clean_human_merge = false` for Rung 3 readiness (`Spec §3.4`).
    pub fn record_human_pr_intervention(
        &self,
        project_id: &str,
        workitem_id: &str,
        reason: &str,
        occurred_at_ms: i64,
    ) -> Result<(), LedgerError> {
        if workitem_id.trim().is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        let existing = query_rollup_in_tx(&tx, project_id)?;
        let mut entries = parse_rolling_entries(
            existing
                .as_ref()
                .map(|r| r.rolling_outcomes_json.as_str())
                .unwrap_or("[]"),
        );
        let already = entries.iter().any(|e| {
            matches!(
                e,
                RollingRollupEntry::HumanPrIntervention {
                    workitem_id: wi,
                    reason: r,
                    ..
                } if wi == workitem_id && r == reason
            )
        });
        if !already {
            push_rolling_entry(
                &mut entries,
                RollingRollupEntry::HumanPrIntervention {
                    workitem_id: workitem_id.to_string(),
                    reason: reason.to_string(),
                    at_ms: occurred_at_ms,
                },
            );
            let rolling_json = serialize_rolling_entries(&entries);
            let updated = match existing {
                Some(mut prev) => {
                    prev.rolling_outcomes_json = rolling_json;
                    prev
                }
                None => ProjectRollupRow {
                    project_id: project_id.to_string(),
                    merged_delivery_prs: 0,
                    retro_watermark_pr_count: 0,
                    last_post_merge_break_at_ms: None,
                    last_human_revert_at_ms: None,
                    rolling_outcomes_json: rolling_json,
                },
            };
            upsert_rollup_in_tx(&tx, &updated)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Check whether `workitem_id` experienced any recorded human intervention (`changes_requested`,
    /// `/tsf rework`, manual commit push) OR has a `merged_head_sha` differing from the latest
    /// factory-authored coding Run's `head_sha` in `runs` (`Spec §3.4` clean human-merge check).
    pub fn has_unclean_human_merge_signals(
        &self,
        project_id: &str,
        workitem_id: &str,
        merged_head_sha: Option<&str>,
    ) -> Result<bool, LedgerError> {
        if let Some(rollup) = self.get_project_rollup(project_id)? {
            let entries = parse_rolling_entries(&rollup.rolling_outcomes_json);
            if entries.iter().any(|e| {
                matches!(
                    e,
                    RollingRollupEntry::HumanPrIntervention {
                        workitem_id: wi,
                        ..
                    } if wi == workitem_id
                )
            }) {
                return Ok(true);
            }
        }

        let latest_factory_head: Option<String> = self
            .conn
            .query_row(
                "SELECT head_sha
                 FROM runs
                 WHERE project_id = ?1
                   AND workitem_id = ?2
                   AND task IN ('implement', 'rework')
                   AND head_sha IS NOT NULL
                   AND head_sha != ''
                 ORDER BY COALESCE(finished_at_ms, started_at_ms) DESC, run_ulid DESC
                 LIMIT 1",
                params![project_id, workitem_id],
                |r| r.get(0),
            )
            .optional()?;

        if let (Some(factory_sha), Some(merged_sha)) = (
            latest_factory_head.as_deref(),
            merged_head_sha.map(str::trim).filter(|s| !s.is_empty()),
        ) && !factory_sha.eq_ignore_ascii_case(merged_sha)
        {
            return Ok(true);
        }

        Ok(false)
    }

    /// Check whether `commit_sha` matches a factory-published `implement` / `rework` `head_sha`
    /// recorded in `runs` for `(project_id, workitem_id)`.
    pub fn is_known_factory_coding_sha(
        &self,
        project_id: &str,
        workitem_id: &str,
        commit_sha: &str,
    ) -> Result<bool, LedgerError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*)
             FROM runs
             WHERE project_id = ?1
               AND workitem_id = ?2
               AND task IN ('implement', 'rework')
               AND LOWER(COALESCE(head_sha, '')) = LOWER(?3)",
            params![project_id, workitem_id, commit_sha.trim()],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    /// Returns `true` if `runs` has at least one factory `implement` or `rework` Run recorded
    /// for `(project_id, workitem_id)`.
    pub fn has_factory_coding_runs(
        &self,
        project_id: &str,
        workitem_id: &str,
    ) -> Result<bool, LedgerError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*)
             FROM runs
             WHERE project_id = ?1
               AND workitem_id = ?2
               AND task IN ('implement', 'rework')
               AND head_sha IS NOT NULL
               AND head_sha != ''",
            params![project_id, workitem_id],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    /// Record a Work-item `ReworkCapReached` or post-eligibility failure in
    /// `project_rollups.rolling_outcomes_json` and return the chronological trailing `5` distinct
    /// Work-item outcomes (`true` = merged, `false` = failed) for Circuit-Breaker #3 (`#52` AC 4).
    pub fn record_autonomy_workitem_failure(
        &self,
        project_id: &str,
        workitem_id: &str,
        epoch_id: u32,
        fault_code: &str,
        detail: &str,
        occurred_at_ms: i64,
    ) -> Result<Vec<bool>, LedgerError> {
        let thread_id = format!("{workitem_id}/epoch/{epoch_id}/{fault_code}");
        let tx = self.conn.unchecked_transaction()?;
        let existing = query_rollup_in_tx(&tx, project_id)?;
        let mut entries = parse_rolling_entries(
            existing
                .as_ref()
                .map(|r| r.rolling_outcomes_json.as_str())
                .unwrap_or("[]"),
        );
        let already = entries.iter().any(|e| {
            matches!(
                e,
                RollingRollupEntry::AutonomyFailure { thread_id: tid, .. } if tid == &thread_id
            )
        });
        if !already {
            push_rolling_entry(
                &mut entries,
                RollingRollupEntry::AutonomyFailure {
                    workitem_id: workitem_id.to_string(),
                    thread_id,
                    epoch_id,
                    fault_code: fault_code.to_string(),
                    detail: detail.to_string(),
                    at_ms: occurred_at_ms,
                },
            );
            let rolling_json = serialize_rolling_entries(&entries);
            let updated = match existing {
                Some(mut prev) => {
                    prev.rolling_outcomes_json = rolling_json;
                    prev
                }
                None => ProjectRollupRow {
                    project_id: project_id.to_string(),
                    merged_delivery_prs: 0,
                    retro_watermark_pr_count: 0,
                    last_post_merge_break_at_ms: None,
                    last_human_revert_at_ms: None,
                    rolling_outcomes_json: rolling_json,
                },
            };
            upsert_rollup_in_tx(&tx, &updated)?;
        }
        tx.commit()?;
        self.query_trailing_autonomy_workitem_outcomes(project_id, AUTONOMY_CIRCUIT_BREAKER_WINDOW)
    }

    /// Query chronological (`oldest -> newest`) boolean Work-item outcomes across up to `window`
    /// distinct trailing `workitem_id`s on `project_id` from `project_rollups.rolling_outcomes_json`
    /// (`#52` AC 4, Spec §1.6, §2.3 Circuit-Breaker #3).
    pub fn query_trailing_autonomy_workitem_outcomes(
        &self,
        project_id: &str,
        window: usize,
    ) -> Result<Vec<bool>, LedgerError> {
        if window == 0 {
            return Ok(Vec::new());
        }
        let Some(rollup) = self.get_project_rollup(project_id)? else {
            return Ok(Vec::new());
        };
        let entries = parse_rolling_entries(&rollup.rolling_outcomes_json);
        let mut seen = BTreeSet::new();
        let mut newest_first = Vec::new();
        for entry in entries.into_iter().rev() {
            let (wi, passed) = match entry {
                RollingRollupEntry::DeliveryMerged { workitem_id, .. } => (workitem_id, true),
                RollingRollupEntry::AutonomyFailure { workitem_id, .. } => (workitem_id, false),
                _ => continue,
            };
            if wi.trim().is_empty() || !seen.insert(wi) {
                continue;
            }
            newest_first.push(passed);
            if newest_first.len() >= window {
                break;
            }
        }
        newest_first.reverse();
        Ok(newest_first)
    }

    /// Record a post-merge `base_branch` break timestamp on `project_rollups`.
    pub fn record_post_merge_base_break(
        &self,
        project_id: &str,
        occurred_at_ms: i64,
    ) -> Result<ProjectRollupRow, LedgerError> {
        let tx = self.conn.unchecked_transaction()?;
        let existing = query_rollup_in_tx(&tx, project_id)?;
        let updated = match existing {
            Some(mut prev) => {
                prev.last_post_merge_break_at_ms = Some(occurred_at_ms);
                prev
            }
            None => ProjectRollupRow {
                project_id: project_id.to_string(),
                merged_delivery_prs: 0,
                retro_watermark_pr_count: 0,
                last_post_merge_break_at_ms: Some(occurred_at_ms),
                last_human_revert_at_ms: None,
                rolling_outcomes_json: "[]".into(),
            },
        };
        upsert_rollup_in_tx(&tx, &updated)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Record a human `Revert` on `base_branch` strictly in `project_rollups` (`last_human_revert_at_ms`
    /// and `rolling_outcomes_json`, Spec §1.6).
    pub fn record_human_revert(
        &self,
        project_id: &str,
        commit_sha: Option<&str>,
        occurred_at_ms: i64,
    ) -> Result<ProjectRollupRow, LedgerError> {
        let tx = self.conn.unchecked_transaction()?;
        let existing = query_rollup_in_tx(&tx, project_id)?;
        let mut entries = parse_rolling_entries(
            existing
                .as_ref()
                .map(|r| r.rolling_outcomes_json.as_str())
                .unwrap_or("[]"),
        );
        push_rolling_entry(
            &mut entries,
            RollingRollupEntry::HumanRevert {
                commit_sha: commit_sha.map(str::to_string),
                at_ms: occurred_at_ms,
            },
        );
        let rolling_json = serialize_rolling_entries(&entries);
        let updated = match existing {
            Some(mut prev) => {
                prev.last_human_revert_at_ms = Some(occurred_at_ms);
                prev.rolling_outcomes_json = rolling_json;
                prev
            }
            None => ProjectRollupRow {
                project_id: project_id.to_string(),
                merged_delivery_prs: 0,
                retro_watermark_pr_count: 0,
                last_post_merge_break_at_ms: None,
                last_human_revert_at_ms: Some(occurred_at_ms),
                rolling_outcomes_json: rolling_json,
            },
        };
        upsert_rollup_in_tx(&tx, &updated)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Advance `project_rollups.retro_watermark_pr_count` to `explicit_watermark` (or current
    /// `merged_delivery_prs` when `None`) once a `Retro` Run completes (`#50` AC 4).
    pub fn advance_retro_watermark(
        &self,
        project_id: &str,
        explicit_watermark: Option<i64>,
    ) -> Result<ProjectRollupRow, LedgerError> {
        let tx = self.conn.unchecked_transaction()?;
        let existing = query_rollup_in_tx(&tx, project_id)?;
        let updated = match existing {
            Some(mut prev) => {
                let target = explicit_watermark.unwrap_or(prev.merged_delivery_prs);
                prev.retro_watermark_pr_count = prev.retro_watermark_pr_count.max(target);
                prev
            }
            None => ProjectRollupRow {
                project_id: project_id.to_string(),
                merged_delivery_prs: 0,
                retro_watermark_pr_count: explicit_watermark.unwrap_or(0),
                last_post_merge_break_at_ms: None,
                last_human_revert_at_ms: None,
                rolling_outcomes_json: "[]".into(),
            },
        };
        tx.execute(
            "INSERT OR REPLACE INTO project_rollups (
                project_id, merged_delivery_prs, retro_watermark_pr_count,
                last_post_merge_break_at_ms, last_human_revert_at_ms, rolling_outcomes_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                updated.project_id,
                updated.merged_delivery_prs,
                updated.retro_watermark_pr_count,
                updated.last_post_merge_break_at_ms,
                updated.last_human_revert_at_ms,
                updated.rolling_outcomes_json,
            ],
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Transition an `'open'` `ticket_dedupe` row to `'ready'` when the operator promotes an intake
    /// ticket to `tsf:ready` (never overwriting `'completed'`, `'not_planned'`, or `'duplicate'`).
    pub fn mark_ticket_dedupe_triaged_ready(
        &self,
        project_id: &str,
        issue_number: i64,
    ) -> Result<usize, LedgerError> {
        let updated = self.conn.execute(
            "UPDATE ticket_dedupe
             SET issue_state = 'ready'
             WHERE project_id = ?1 AND issue_number = ?2 AND LOWER(issue_state) = 'open'",
            params![project_id, issue_number],
        )?;
        Ok(updated)
    }

    /// Count scheduled `Scout` / `Retro` / `Ratchet` Runs executed on `project_id` at or after `since_ms`
    /// (`max_scheduled_runs_per_day` guard, `#50` AC 2).
    pub fn count_scheduled_runs_since(
        &self,
        project_id: &str,
        since_ms: i64,
    ) -> Result<u32, LedgerError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*)
             FROM runs
             WHERE project_id = ?1
               AND started_at_ms >= ?2
               AND (task IN ('scout', 'explore', 'retro', 'ratchet', 'upstream_assess') OR workitem_id LIKE 'sched/%')",
            params![project_id, since_ms],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as u32)
    }

    /// Search `runs_fts` on `project_id` for significant tokens from `query_title` and extract
    /// linked issue numbers (`workitem/<owner>/<repo>/issue/<n>`) for Layer-2 `Scout` similarity.
    pub fn find_fts_similar_workitem_issues(
        &self,
        project_id: &str,
        query_title: &str,
        limit: usize,
    ) -> Result<BTreeSet<u64>, LedgerError> {
        let fts_query = build_safe_fts_or_query(query_title);
        if fts_query.is_empty() {
            return Ok(BTreeSet::new());
        }

        let mut stmt = self.conn.prepare(
            "SELECT r.workitem_id
             FROM runs_fts
             JOIN runs r ON r.run_ulid = runs_fts.run_ulid
             WHERE r.project_id = ?1 AND runs_fts MATCH ?2
             ORDER BY bm25(runs_fts) ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![project_id, fts_query, limit.max(1) as i64], |row| {
            row.get::<_, String>(0)
        })?;

        let mut issues = BTreeSet::new();
        for wi_res in rows {
            let wi = wi_res?;
            if let Some(num) = parse_issue_number_from_workitem_id(&wi) {
                issues.insert(num);
            }
        }
        Ok(issues)
    }

    /// Project historical `review-finding@1`, `flake-sighting@1`, and `check-failure@1` sightings
    /// on `project_id` for `Retro` recurring (`>= 2`) clustering (`#50` AC 4).
    pub fn list_retro_finding_candidates(
        &self,
        project_id: &str,
        since_ms: Option<i64>,
        limit: usize,
    ) -> Result<Vec<RetroFindingCandidate>, LedgerError> {
        let min_ms = since_ms.unwrap_or(0);
        let mut stmt = self.conn.prepare(
            "SELECT block_schema, workitem_id, payload_json
             FROM events
             WHERE project_id = ?1
               AND created_at_ms >= ?2
               AND block_schema IN ('review-finding@1', 'flake-sighting@1', 'check-failure@1')
             ORDER BY cursor_id DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![project_id, min_ms, limit.max(1) as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;

        let mut out = Vec::new();
        for item in rows {
            let (schema, workitem_id, payload_raw) = item?;
            let Ok(val) = serde_json::from_str::<Value>(&payload_raw) else {
                continue;
            };
            let repo = val
                .get("repo")
                .and_then(Value::as_str)
                .unwrap_or(project_id)
                .to_string();

            match schema.as_str() {
                "review-finding@1" => {
                    let path = val
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let msg = val
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !msg.trim().is_empty() {
                        out.push(RetroFindingCandidate {
                            source: RetroFindingSource::ReviewFinding,
                            repo,
                            step_or_path: path,
                            raw_key_or_message: msg,
                            workitem_id,
                        });
                    }
                }
                s if s == FLAKE_SIGHTING_BLOCK_SCHEMA => {
                    let step = val
                        .get("step_name")
                        .or_else(|| val.get("failing_step"))
                        .and_then(Value::as_str)
                        .unwrap_or("tsf/check")
                        .to_string();
                    let sig = val
                        .get("failure_sig_hash")
                        .or_else(|| val.get("summary"))
                        .and_then(Value::as_str)
                        .unwrap_or(&step)
                        .to_string();
                    out.push(RetroFindingCandidate {
                        source: RetroFindingSource::FlakeSighting,
                        repo,
                        step_or_path: step,
                        raw_key_or_message: sig,
                        workitem_id,
                    });
                }
                "check-failure@1" => {
                    let step = val
                        .get("failing_step")
                        .or_else(|| val.get("step_name"))
                        .and_then(Value::as_str)
                        .unwrap_or("tsf/check")
                        .to_string();
                    let sig = val
                        .get("failure_sig_hash")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !sig.trim().is_empty() {
                        out.push(RetroFindingCandidate {
                            source: RetroFindingSource::CheckFailure,
                            repo,
                            step_or_path: step,
                            raw_key_or_message: sig,
                            workitem_id,
                        });
                    }
                }
                _ => {}
            }
        }

        // Also include any `ci_health` `flake` rows that had no matching `flake-sighting@1` event.
        if out
            .iter()
            .all(|c| c.source != RetroFindingSource::FlakeSighting)
        {
            let mut ci_stmt = self.conn.prepare(
                "SELECT repo, step_name, COALESCE(failure_sig_hash, step_name)
                 FROM ci_health
                 WHERE project_id = ?1 AND recorded_at_ms >= ?2 AND event_kind = 'flake'
                 ORDER BY sighting_id DESC
                 LIMIT ?3",
            )?;
            let ci_rows =
                ci_stmt.query_map(params![project_id, min_ms, limit.max(1) as i64], |r| {
                    Ok(RetroFindingCandidate {
                        source: RetroFindingSource::FlakeSighting,
                        repo: r.get(0)?,
                        step_or_path: r.get(1)?,
                        raw_key_or_message: r.get(2)?,
                        workitem_id: None,
                    })
                })?;
            for r in ci_rows {
                out.push(r?);
            }
        }

        Ok(out)
    }

    /// Compute Rung 1, Rung 2, and Rung 3 SQL graduation metrics directly from `runs-ledger.db`
    /// (`#50` AC 1, Spec §3.4).
    pub fn query_project_readiness_metrics(
        &self,
        project_id: &str,
        has_non_empty_checks: bool,
        adversarial_stage1_enabled: bool,
        adversarial_stage2_enabled: bool,
    ) -> Result<ProjectReadinessMetrics, LedgerError> {
        let rollup = self.get_project_rollup(project_id)?;

        // 1. Merged delivery PR count (`project_rollups.merged_delivery_prs` unioned with landed delivery workitems).
        let landed_workitems_count: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT workitem_id)
             FROM runs
             WHERE project_id = ?1
               AND landed_at_ms IS NOT NULL
               AND task IN ('implement', 'rework')",
            params![project_id],
            |r| r.get(0),
        )?;
        let rollup_merged = rollup
            .as_ref()
            .map(|r| r.merged_delivery_prs.max(0))
            .unwrap_or(0);
        let merged_delivery_prs = rollup_merged.max(landed_workitems_count.max(0)) as u64;

        // Cutoff timestamp of the 20th most recent merged delivery PR (for trailing-20 break/revert checks).
        let trailing_20_cutoff_ms =
            self.query_trailing_20_merge_cutoff_ms(project_id, rollup.as_ref())?;

        // 2. Post-merge `base_branch` breaks (total & trailing 20).
        let (mut total_base_breaks, mut trailing_20_base_breaks, latest_break_run_ms): (
            i64,
            i64,
            Option<i64>,
        ) = self.conn.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN started_at_ms >= ?2 THEN 1 ELSE 0 END), 0),
                    MAX(started_at_ms)
             FROM runs
             WHERE project_id = ?1 AND fault_code = 'BaseBranchBroken'",
            params![project_id, trailing_20_cutoff_ms],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if let Some(rollup_break_ms) = rollup.as_ref().and_then(|r| r.last_post_merge_break_at_ms)
            && latest_break_run_ms.is_none_or(|run_ms| rollup_break_ms > run_ms)
        {
            total_base_breaks += 1;
            if rollup_break_ms >= trailing_20_cutoff_ms {
                trailing_20_base_breaks += 1;
            }
        }

        // 3. Human reverts (total & trailing 20) from `project_rollups.rolling_outcomes_json` & `last_human_revert_at_ms`.
        let rollup_entries = rollup
            .as_ref()
            .map(|r| parse_rolling_entries(&r.rolling_outcomes_json))
            .unwrap_or_default();
        let mut total_reverts: i64 = 0;
        let mut trailing_20_reverts: i64 = 0;
        let mut latest_revert_entry_ms: Option<i64> = None;
        for entry in &rollup_entries {
            if let RollingRollupEntry::HumanRevert { at_ms, .. } = entry {
                total_reverts += 1;
                if *at_ms >= trailing_20_cutoff_ms {
                    trailing_20_reverts += 1;
                }
                latest_revert_entry_ms =
                    Some(latest_revert_entry_ms.map_or(*at_ms, |prev| prev.max(*at_ms)));
            }
        }
        if let Some(rollup_rev_ms) = rollup.as_ref().and_then(|r| r.last_human_revert_at_ms)
            && latest_revert_entry_ms.is_none_or(|ev_ms| rollup_rev_ms > ev_ms)
        {
            total_reverts += 1;
            if rollup_rev_ms >= trailing_20_cutoff_ms {
                trailing_20_reverts += 1;
            }
        }

        // 4. `CIRefused` / `RunnerFault` rate across all Runs on `project_id`.
        let (total_runs_i64, fault_runs_i64): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN fault_code = 'CIRefused' OR failure_bucket = 'RunnerFault' THEN 1 ELSE 0 END), 0)
             FROM runs
             WHERE project_id = ?1",
            params![project_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        // 5. Scheduled / intake ticket triage precision & duplicate-filing escapes (`ticket_dedupe`).
        let (consecutive_triaged, accepted_triaged, duplicate_escapes) =
            self.query_scheduled_ticket_triage_stats(project_id)?;

        // 6. Clean human-merge acceptance across trailing `<= 20` Ready-for-Review PRs.
        let (trailing_rfr_prs, clean_human_merged_prs) =
            self.query_trailing_clean_human_merge_stats(project_id, rollup.as_ref())?;

        // 7. Gate-4 flaky-rerun rate (`ci_health` distinct check runs + `flake` sightings).
        let (ci_distinct_runs, ci_flake_rows): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(DISTINCT run_ulid),
                    COUNT(DISTINCT CASE WHEN event_kind = 'flake' THEN run_ulid END)
             FROM ci_health
             WHERE project_id = ?1",
            params![project_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let check_runs_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM runs WHERE project_id = ?1 AND task = 'check'",
            params![project_id],
            |r| r.get(0),
        )?;
        let flake_events_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM events WHERE project_id = ?1 AND block_schema = ?2",
            params![project_id, FLAKE_SIGHTING_BLOCK_SCHEMA],
            |r| r.get(0),
        )?;
        let total_check_evaluations = ci_distinct_runs.max(check_runs_count).max(0) as u64;
        let flaky_rerun_sightings = ci_flake_rows.max(flake_events_count).max(0) as u64;

        // 8. Trailing consecutive `[adversarial]` pass streak across distinct PRs / Work items.
        let trailing_adversarial_pass_streak =
            self.query_trailing_adversarial_pass_streak(project_id)?;

        Ok(ProjectReadinessMetrics {
            project_id: project_id.to_string(),
            has_non_empty_checks,
            adversarial_stage1_enabled,
            adversarial_stage2_enabled,
            merged_delivery_prs,
            post_merge_base_branch_breaks: total_base_breaks.max(0) as u64,
            trailing_20_post_merge_breaks: trailing_20_base_breaks.max(0) as u64,
            human_reverts: total_reverts.max(0) as u64,
            trailing_20_human_reverts: trailing_20_reverts.max(0) as u64,
            total_runs: total_runs_i64.max(0) as u64,
            ci_refused_or_runner_fault_runs: fault_runs_i64.max(0) as u64,
            consecutive_triaged_scheduled_tickets: consecutive_triaged,
            accepted_triaged_scheduled_tickets: accepted_triaged,
            duplicate_escapes,
            trailing_ready_for_review_prs: trailing_rfr_prs,
            clean_human_merge_accepted_prs: clean_human_merged_prs,
            total_check_evaluations,
            flaky_rerun_sightings,
            trailing_adversarial_pass_streak,
        })
    }

    fn query_trailing_20_merge_cutoff_ms(
        &self,
        project_id: &str,
        rollup: Option<&ProjectRollupRow>,
    ) -> Result<i64, LedgerError> {
        if let Some(row) = rollup {
            let mut merge_timestamps: Vec<i64> = parse_rolling_entries(&row.rolling_outcomes_json)
                .into_iter()
                .filter_map(|e| match e {
                    RollingRollupEntry::DeliveryMerged { at_ms, .. } if at_ms > 0 => Some(at_ms),
                    _ => None,
                })
                .collect();
            if merge_timestamps.len() >= 20 {
                merge_timestamps.sort_unstable_by(|a, b| b.cmp(a));
                return Ok(merge_timestamps[19]);
            }
        }

        // Fallback to landed `runs` timestamps if `< 20` merge timestamps are recorded in `project_rollups`.
        let mut run_stmt = self.conn.prepare(
            "SELECT MAX(landed_at_ms) AS landed_ms
             FROM runs
             WHERE project_id = ?1 AND landed_at_ms IS NOT NULL
             GROUP BY workitem_id
             ORDER BY landed_ms DESC
             LIMIT 20",
        )?;
        let run_rows = run_stmt.query_map(params![project_id], |r| r.get::<_, i64>(0))?;
        let mut run_ts = Vec::new();
        for ts in run_rows {
            run_ts.push(ts?);
        }
        if run_ts.len() == 20 {
            Ok(*run_ts.last().unwrap_or(&0))
        } else {
            Ok(0)
        }
    }

    fn query_scheduled_ticket_triage_stats(
        &self,
        project_id: &str,
    ) -> Result<(u64, u64, u64), LedgerError> {
        let duplicate_escapes: i64 = self.conn.query_row(
            "SELECT COUNT(*)
             FROM ticket_dedupe
             WHERE project_id = ?1
               AND source_kind IN ('scout', 'public_issue', 'retro', 'upstream_watch')
               AND LOWER(issue_state) = 'duplicate'",
            params![project_id],
            |r| r.get(0),
        )?;

        // Ordered newest-first across all triaged (`issue_state != 'open'`) scheduled/intake tickets.
        let mut stmt = self.conn.prepare(
            "SELECT LOWER(issue_state)
             FROM ticket_dedupe
             WHERE project_id = ?1
               AND source_kind IN ('scout', 'public_issue', 'retro', 'upstream_watch')
               AND LOWER(issue_state) != 'open'
             ORDER BY created_at_ms DESC, rowid DESC",
        )?;
        let rows = stmt.query_map(params![project_id], |r| r.get::<_, String>(0))?;
        let mut states = Vec::new();
        for st in rows {
            states.push(st?);
        }

        if states.is_empty() {
            return Ok((0, 0, duplicate_escapes.max(0) as u64));
        }

        let is_accepted = |s: &str| matches!(s, "completed" | "ready" | "accepted");
        if states.len() <= 10 {
            let total_all = states.len() as u64;
            let accepted_all = states.iter().filter(|s| is_accepted(s)).count() as u64;
            return Ok((total_all, accepted_all, duplicate_escapes.max(0) as u64));
        }

        // Evaluate strictly on the trailing (most recent) 10 consecutive triaged tickets.
        let trailing_10 = &states[..10];
        let accepted_10 = trailing_10.iter().filter(|s| is_accepted(s)).count() as u64;
        Ok((10, accepted_10, duplicate_escapes.max(0) as u64))
    }

    fn query_trailing_clean_human_merge_stats(
        &self,
        project_id: &str,
        rollup: Option<&ProjectRollupRow>,
    ) -> Result<(u64, u64), LedgerError> {
        let rollup_outcomes: Vec<bool> = rollup
            .map(|r| {
                parse_rolling_entries(&r.rolling_outcomes_json)
                    .into_iter()
                    .filter_map(|e| match e {
                        RollingRollupEntry::DeliveryMerged {
                            clean_human_merge, ..
                        } => Some(clean_human_merge),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        if !rollup_outcomes.is_empty() {
            let start = rollup_outcomes.len().saturating_sub(MAX_ROLLING_OUTCOMES_WINDOW);
            let slice = &rollup_outcomes[start..];
            let total = slice.len() as u64;
            let clean = slice.iter().filter(|&&c| c).count() as u64;
            return Ok((total, clean));
        }

        // Fallback: inspect up to 20 landed delivery `workitem_id`s in `runs` (clean when `MAX(epoch_id) == 1`).
        let mut run_stmt = self.conn.prepare(
            "SELECT MAX(epoch_id), MAX(landed_at_ms) AS landed_ms
             FROM runs
             WHERE project_id = ?1 AND landed_at_ms IS NOT NULL
             GROUP BY workitem_id
             ORDER BY landed_ms DESC
             LIMIT 20",
        )?;
        let run_rows = run_stmt.query_map(params![project_id], |r| r.get::<_, i64>(0))?;
        let mut total = 0u64;
        let mut clean = 0u64;
        for max_epoch in run_rows {
            total += 1;
            if max_epoch? <= 1 {
                clean += 1;
            }
        }
        Ok((total, clean))
    }

    fn query_trailing_adversarial_pass_streak(&self, project_id: &str) -> Result<u64, LedgerError> {
        // Order adversarial Runs newest-first; Rung 3 (`Spec §3.4`) requires BOTH Stage 1
        // (`adversarial_stage1`) AND Stage 2 (`adversarial_verify`) to have run and passed on each
        // consecutive PR's latest evaluated commit.
        #[derive(Default)]
        struct LatestWorkitemAdversarial {
            stage1: Option<(bool, Option<String>)>,
            stage2: Option<(bool, Option<String>)>,
        }

        let mut stmt = self.conn.prepare(
            "SELECT workitem_id, task, head_sha, failure_bucket, fault_code
             FROM runs
             WHERE project_id = ?1
               AND task IN ('adversarial_stage1', 'adversarial_verify')
             ORDER BY COALESCE(finished_at_ms, started_at_ms) DESC, run_ulid DESC",
        )?;
        let rows = stmt.query_map(params![project_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;

        let mut ordered_workitems: Vec<String> = Vec::new();
        let mut by_workitem: BTreeMap<String, LatestWorkitemAdversarial> = BTreeMap::new();
        for item in rows {
            let (wi, task, head_sha, bucket, fault) = item?;
            let passed = bucket.is_none() && fault.is_none();
            if !by_workitem.contains_key(&wi) {
                ordered_workitems.push(wi.clone());
            }
            let entry = by_workitem.entry(wi).or_default();
            match task.as_str() {
                "adversarial_stage1" if entry.stage1.is_none() => {
                    entry.stage1 = Some((passed, head_sha));
                }
                "adversarial_verify" if entry.stage2.is_none() => {
                    entry.stage2 = Some((passed, head_sha));
                }
                _ => {}
            }
        }

        let mut streak = 0u64;
        for wi in ordered_workitems {
            let Some(entry) = by_workitem.get(&wi) else {
                break;
            };
            let both_passed = match (&entry.stage1, &entry.stage2) {
                (Some((true, s1_sha)), Some((true, s2_sha))) => match (s1_sha, s2_sha) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                },
                _ => false,
            };
            if both_passed {
                streak += 1;
            } else {
                break;
            }
        }
        Ok(streak)
    }
}

fn query_rollup_in_tx(
    tx: &rusqlite::Transaction<'_>,
    project_id: &str,
) -> Result<Option<ProjectRollupRow>, LedgerError> {
    tx.query_row(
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

fn upsert_rollup_in_tx(
    tx: &rusqlite::Transaction<'_>,
    updated: &ProjectRollupRow,
) -> Result<(), LedgerError> {
    tx.execute(
        "INSERT OR REPLACE INTO project_rollups (
            project_id, merged_delivery_prs, retro_watermark_pr_count,
            last_post_merge_break_at_ms, last_human_revert_at_ms, rolling_outcomes_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            updated.project_id,
            updated.merged_delivery_prs,
            updated.retro_watermark_pr_count,
            updated.last_post_merge_break_at_ms,
            updated.last_human_revert_at_ms,
            updated.rolling_outcomes_json,
        ],
    )?;
    Ok(())
}

fn push_rolling_entry(entries: &mut Vec<RollingRollupEntry>, item: RollingRollupEntry) {
    entries.push(item);
    if entries.len() > MAX_ROLLING_HISTORY_ENTRIES {
        let drain_count = entries.len() - MAX_ROLLING_HISTORY_ENTRIES;
        entries.drain(0..drain_count);
    }
}

fn serialize_rolling_entries(entries: &[RollingRollupEntry]) -> String {
    serde_json::to_string(entries).unwrap_or_else(|_| "[]".into())
}

fn parse_rolling_entries(raw_json: &str) -> Vec<RollingRollupEntry> {
    if let Ok(entries) = serde_json::from_str::<Vec<RollingRollupEntry>>(raw_json) {
        return entries;
    }
    if let Ok(bools) = serde_json::from_str::<Vec<bool>>(raw_json) {
        return bools
            .into_iter()
            .enumerate()
            .map(|(idx, clean)| RollingRollupEntry::DeliveryMerged {
                workitem_id: format!("legacy-{idx}"),
                pr_number: 0,
                clean_human_merge: clean,
                at_ms: 0,
            })
            .collect();
    }
    if let Ok(vals) = serde_json::from_str::<Vec<Value>>(raw_json) {
        let mut out = Vec::new();
        for (idx, v) in vals.into_iter().enumerate() {
            if let Ok(typed) = serde_json::from_value::<RollingRollupEntry>(v.clone()) {
                out.push(typed);
            } else if let Some(b) = v.as_bool().or_else(|| {
                v.get("clean_human_merge")
                    .or_else(|| v.get("passed"))
                    .and_then(Value::as_bool)
            }) {
                out.push(RollingRollupEntry::DeliveryMerged {
                    workitem_id: format!("legacy-{idx}"),
                    pr_number: 0,
                    clean_human_merge: b,
                    at_ms: 0,
                });
            }
        }
        return out;
    }
    Vec::new()
}

fn build_safe_fts_or_query(title: &str) -> String {
    let mut terms = BTreeSet::new();
    let mut cur = String::new();
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            if cur.len() >= 4 {
                terms.insert(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        terms.insert(cur);
    }

    terms
        .into_iter()
        .take(10)
        .map(|t| format!("\"{t}\""))
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn parse_issue_number_from_workitem_id(workitem_id: &str) -> Option<u64> {
    let (_, issue_tail) = workitem_id.trim().rsplit_once("/issue/")?;
    let digits: String = issue_tail
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let num = digits.parse::<u64>().ok()?;
    (num > 0).then_some(num)
}
