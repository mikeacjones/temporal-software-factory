//! Automated daily SQLite `VACUUM INTO` hot backups and `14` daily + `4` weekly
//! retention pruning for `temporal.db`, `runs-ledger.db`, `host.toml`, and `projects.toml`
//! (ADR-0002, Spec §1.4).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_DAILY_RETENTION: usize = 14;
pub const DEFAULT_WEEKLY_RETENTION: usize = 4;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("required database missing at '{path}'")]
    MissingDatabase { path: PathBuf },

    #[error("invalid backup date '{0}' (expected YYYY-MM-DD)")]
    InvalidDate(String),

    #[error("SQLite VACUUM INTO failed for '{path}': {source}")]
    Sqlite {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },

    #[error("backup I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Calendar date (`YYYY-MM-DD`, UTC) implemented without `chrono` (ADR-0010).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BackupDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl BackupDate {
    pub fn new(year: i32, month: u8, day: u8) -> Result<Self, BackupError> {
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return Err(BackupError::InvalidDate(format!(
                "{year:04}-{month:02}-{day:02}"
            )));
        }
        let max_day = days_in_month(year, month);
        if day > max_day {
            return Err(BackupError::InvalidDate(format!(
                "{year:04}-{month:02}-{day:02}"
            )));
        }
        Ok(Self { year, month, day })
    }

    /// Return today's UTC date from system clock.
    pub fn today_utc() -> Self {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self::from_days_since_epoch(secs.div_euclid(86_400))
    }

    pub fn format_ymd(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    pub fn parse_ymd(input: &str) -> Option<Self> {
        let bytes = input.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return None;
        }
        let year: i32 = input[0..4].parse().ok()?;
        let month: u8 = input[5..7].parse().ok()?;
        let day: u8 = input[8..10].parse().ok()?;
        Self::new(year, month, day).ok()
    }

    /// Days since Unix epoch `1970-01-01` (Howard Hinnant's civil-from-days algorithm).
    pub fn days_since_epoch(self) -> i64 {
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = (y - era * 400) as u64;
        let m = u64::from(self.month);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + (doe as i64) - 719_468
    }

    /// Inverse of [`days_since_epoch`] (Howard Hinnant's civil-from-days algorithm).
    pub fn from_days_since_epoch(z: i64) -> Self {
        let z = z + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = (y + i64::from(m <= 2)) as i32;
        Self {
            year,
            month: m as u8,
            day: d as u8,
        }
    }

    /// Monday-aligned week index (`1970-01-01` was Thursday, offset `+3`).
    pub fn week_bucket(self) -> i64 {
        (self.days_since_epoch() + 3).div_euclid(7)
    }
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// Configuration for [`run_hot_backups`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotBackupConfig {
    pub state_dir: PathBuf,
    pub backups_dir: PathBuf,
    pub daily_retention: usize,
    pub weekly_retention: usize,
    pub require_temporal_db: bool,
    pub require_runs_ledger_db: bool,
}

impl HotBackupConfig {
    pub fn for_state_dir(state_dir: impl AsRef<Path>) -> Self {
        let state_dir = state_dir.as_ref().to_path_buf();
        let backups_dir = state_dir.join("backups");
        Self {
            state_dir,
            backups_dir,
            daily_retention: DEFAULT_DAILY_RETENTION,
            weekly_retention: DEFAULT_WEEKLY_RETENTION,
            require_temporal_db: true,
            require_runs_ledger_db: true,
        }
    }
}

/// Pure retention decision across existing dated backup directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPlan {
    pub keep_daily: Vec<BackupDate>,
    pub keep_weekly: Vec<BackupDate>,
    pub prune: Vec<BackupDate>,
}

/// Deterministically select up to `daily_retention` newest snapshots plus up to
/// `weekly_retention` distinct-week snapshots older than the daily window.
pub fn compute_retention_plan(
    dates: &[BackupDate],
    daily_retention: usize,
    weekly_retention: usize,
) -> RetentionPlan {
    let mut unique: Vec<BackupDate> = dates
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // Sort newest-first
    unique.sort_by(|a, b| b.cmp(a));

    let mut keep_daily = Vec::new();
    let mut keep_weekly = Vec::new();
    let mut prune = Vec::new();
    let mut kept_weeks = BTreeSet::new();

    for date in unique {
        if keep_daily.len() < daily_retention {
            keep_daily.push(date);
            continue;
        }
        let week = date.week_bucket();
        if keep_weekly.len() < weekly_retention && kept_weeks.insert(week) {
            keep_weekly.push(date);
        } else {
            prune.push(date);
        }
    }

    RetentionPlan {
        keep_daily,
        keep_weekly,
        prune,
    }
}

/// Summary returned after a successful hot backup run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotBackupReport {
    pub date_ymd: String,
    pub snapshot_dir: PathBuf,
    pub temporal_db_backed_up: bool,
    pub runs_ledger_db_backed_up: bool,
    pub copied_configs: Vec<String>,
    pub pruned_dirs: Vec<String>,
}

/// Execute SQLite `VACUUM INTO` hot snapshots of `temporal.db` and `runs-ledger.db`,
/// copy `host.toml` and `projects.toml`, and enforce `daily_retention` + `weekly_retention` pruning.
pub fn run_hot_backups(
    cfg: &HotBackupConfig,
    backup_date: BackupDate,
) -> Result<HotBackupReport, BackupError> {
    let date_ymd = backup_date.format_ymd();
    let snapshot_dir = cfg.backups_dir.join(&date_ymd);
    fs::create_dir_all(&snapshot_dir).map_err(|source| BackupError::Io {
        path: snapshot_dir.clone(),
        source,
    })?;

    let temporal_src = cfg.state_dir.join("temporal.db");
    let temporal_backed_up =
        backup_sqlite_db(&temporal_src, &snapshot_dir.join("temporal.db"), cfg.require_temporal_db)?;

    let ledger_src = cfg.state_dir.join("runs-ledger.db");
    let ledger_backed_up = backup_sqlite_db(
        &ledger_src,
        &snapshot_dir.join("runs-ledger.db"),
        cfg.require_runs_ledger_db,
    )?;

    let mut copied_configs = Vec::new();
    for config_name in ["host.toml", "projects.toml"] {
        let src = cfg.state_dir.join(config_name);
        if src.exists() {
            let dst = snapshot_dir.join(config_name);
            let tmp = snapshot_dir.join(format!(".{config_name}.tmp.{}", std::process::id()));
            fs::copy(&src, &tmp).map_err(|source| BackupError::Io {
                path: src.clone(),
                source,
            })?;
            fs::rename(&tmp, &dst).map_err(|source| BackupError::Io {
                path: dst.clone(),
                source,
            })?;
            copied_configs.push(config_name.to_string());
        }
    }

    let pruned_dirs = prune_backup_dirs(
        &cfg.backups_dir,
        cfg.daily_retention,
        cfg.weekly_retention,
    )?;

    Ok(HotBackupReport {
        date_ymd,
        snapshot_dir,
        temporal_db_backed_up: temporal_backed_up,
        runs_ledger_db_backed_up: ledger_backed_up,
        copied_configs,
        pruned_dirs,
    })
}

fn backup_sqlite_db(src: &Path, dst: &Path, required: bool) -> Result<bool, BackupError> {
    if !src.exists() {
        if required {
            return Err(BackupError::MissingDatabase {
                path: src.to_path_buf(),
            });
        }
        return Ok(false);
    }

    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.db");
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    if tmp.exists() {
        fs::remove_file(&tmp).map_err(|source| BackupError::Io {
            path: tmp.clone(),
            source,
        })?;
    }

    let conn = Connection::open(src).map_err(|source| BackupError::Sqlite {
        path: src.to_path_buf(),
        source,
    })?;
    conn.busy_timeout(Duration::from_millis(5000))
        .map_err(|source| BackupError::Sqlite {
            path: src.to_path_buf(),
            source,
        })?;

    let escaped = tmp.display().to_string().replace('\'', "''");
    let sql = format!("VACUUM INTO '{escaped}'");
    if let Err(source) = conn.execute_batch(&sql) {
        let _ = fs::remove_file(&tmp);
        return Err(BackupError::Sqlite {
            path: src.to_path_buf(),
            source,
        });
    }

    fs::rename(&tmp, dst).map_err(|source| BackupError::Io {
        path: dst.to_path_buf(),
        source,
    })?;
    Ok(true)
}

fn prune_backup_dirs(
    backups_dir: &Path,
    daily_retention: usize,
    weekly_retention: usize,
) -> Result<Vec<String>, BackupError> {
    if !backups_dir.exists() {
        return Ok(Vec::new());
    }

    let mut dates = Vec::new();
    let entries = fs::read_dir(backups_dir).map_err(|source| BackupError::Io {
        path: backups_dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| BackupError::Io {
            path: backups_dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(date) = BackupDate::parse_ymd(name)
        {
            dates.push(date);
        }
    }

    let plan = compute_retention_plan(&dates, daily_retention, weekly_retention);
    let mut pruned = Vec::with_capacity(plan.prune.len());
    for date in plan.prune {
        let ymd = date.format_ymd();
        let target = backups_dir.join(&ymd);
        fs::remove_dir_all(&target).map_err(|source| BackupError::Io {
            path: target,
            source,
        })?;
        pruned.push(ymd);
    }
    pruned.sort();
    Ok(pruned)
}
