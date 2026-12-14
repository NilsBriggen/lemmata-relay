//! Hourly hard-delete janitor: expired shares, old crash reports, orphaned files, and debug
//! symbols outside the retention window (newest 5 stable + newest 2 pre-release versions).
//!
//! There are no soft deletes: rows are removed (SQLite `secure_delete` zeroes the pages),
//! blob files are unlinked, and the WAL is truncated afterwards.

use crate::app::Shared;
use crate::config::{CRASH_RETENTION_DAYS, SYMBOL_KEEP_PRERELEASE, SYMBOL_KEEP_STABLE};
use crate::db::Db;
use crate::shares;
use crate::symbols;
use crate::util::now_secs;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{Duration, SystemTime};

/// Files younger than this are never treated as orphans (an upload may be mid-flight).
const ORPHAN_GRACE: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)] // reports stored by older releases lack the newer counters
pub struct Report {
    pub expired_shares: u64,
    pub old_crashes: u64,
    pub old_crash_groups: u64,
    pub orphan_files: u64,
    pub rate_buckets_pruned: u64,
    /// Release versions whose symbols fell out of the retention window (rows + files).
    pub pruned_symbol_versions: u64,
    /// Symbol files removed (pruned versions, legacy raw `.orig`, stale `.tmp`, orphan indexes).
    pub symbol_files_removed: u64,
    pub symbol_bytes_freed: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct JanitorStatus {
    pub interval_secs: u64,
    pub runs: u64,
    pub last_run_at: Option<i64>,
    pub last_ok: Option<bool>,
    pub last_error: Option<String>,
    pub last_report: Option<Report>,
}

impl JanitorStatus {
    /// Pick up the previous run from the database so a restart does not look like "never ran".
    pub fn restore(db: &Db, interval_secs: u64) -> Self {
        let last_run_at = db.meta_get("janitor_last_run").and_then(|v| v.parse().ok());
        let last_report = db
            .meta_get("janitor_last_report")
            .and_then(|v| serde_json::from_str(&v).ok());
        Self {
            interval_secs,
            runs: 0,
            last_run_at,
            last_ok: last_run_at.map(|_| true),
            last_error: None,
            last_report,
        }
    }
}

/// One full sweep as of `now` (unix seconds).
pub fn run_once(state: &Shared, now: i64) -> Result<Report, String> {
    let mut report = Report::default();
    let err = |e: crate::error::ApiError| format!("{e:?}");

    // 1. expired shares: blob + rows + comments
    let expired: Vec<String> = state
        .db
        .with(|c| {
            let mut stmt = c.prepare("SELECT id FROM shares WHERE expires_at <= ?1")?;
            let rows = stmt.query_map([now], |r| r.get(0))?;
            rows.collect()
        })
        .map_err(err)?;
    for id in &expired {
        if shares::delete_share(state, id).map_err(err)? {
            report.expired_shares += 1;
        }
    }

    // 2. crash reports past retention, and the groups that have gone quiet
    let cutoff = now - CRASH_RETENTION_DAYS * 86_400;
    let (crashes, groups) = state
        .db
        .with(|c| {
            let crashes = c.execute("DELETE FROM crashes WHERE received_at < ?1", [cutoff])?;
            let groups = c.execute(
                "DELETE FROM crash_groups WHERE last_seen < ?1
                 OR id NOT IN (SELECT DISTINCT group_id FROM crashes)",
                [cutoff],
            )?;
            Ok((crashes, groups))
        })
        .map_err(err)?;
    report.old_crashes = crashes as u64;
    report.old_crash_groups = groups as u64;

    // 3. blob files nobody points at (crash between file write and row insert, leftover temp files)
    report.orphan_files = sweep_orphan_blobs(state).map_err(|e| e.to_string())?;

    // 4. symbols: retention window (rows first, then files), then legacy raw files, interrupted
    //    writes and indexes without a row
    let root = state.symbols_dir();
    let versions: Vec<String> = state
        .db
        .with(|c| {
            let mut stmt = c.prepare("SELECT DISTINCT version FROM symbols")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect()
        })
        .map_err(err)?;
    let mut freed = symbols::Freed::default();
    for version in symbols::versions_to_prune(&versions, SYMBOL_KEEP_STABLE, SYMBOL_KEEP_PRERELEASE) {
        state
            .db
            .with(|c| c.execute("DELETE FROM symbols WHERE version = ?1", [&version]))
            .map_err(err)?;
        let gone = symbols::delete_version(&root, &version).map_err(|e| format!("pruning symbols {version}: {e}"))?;
        tracing::info!(%version, files = gone.files, bytes = gone.bytes, "pruned symbols outside the retention window");
        freed += gone;
        report.pruned_symbol_versions += 1;
    }
    let known: HashSet<(String, String, String)> = state
        .db
        .with(|c| {
            let mut stmt = c.prepare("SELECT version, target, name FROM symbols")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect()
        })
        .map_err(err)?;
    freed += symbols::sweep_files(&root, &known, ORPHAN_GRACE).map_err(|e| format!("sweeping symbols: {e}"))?;
    report.symbol_files_removed = freed.files;
    report.symbol_bytes_freed = freed.bytes;

    // 5. housekeeping: forget idle rate-limit buckets, give freed pages back, truncate the WAL
    report.rate_buckets_pruned = state.limiter.prune() as u64;
    state
        .db
        .with(|c| {
            c.execute_batch("PRAGMA incremental_vacuum;")?;
            c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        })
        .map_err(err)?;
    Ok(report)
}

fn sweep_orphan_blobs(state: &Shared) -> std::io::Result<u64> {
    let known: HashSet<String> = state
        .db
        .with(|c| {
            let mut stmt = c.prepare("SELECT id FROM shares")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect()
        })
        .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
    let mut removed = 0;
    for entry in std::fs::read_dir(state.blobs_dir())? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let orphan = match name.strip_suffix(".enc") {
            Some(id) => !known.contains(id),
            None => name.ends_with(".tmp"),
        };
        let old_enough = entry
            .metadata()?
            .modified()
            .ok()
            .and_then(|m| SystemTime::now().duration_since(m).ok())
            .is_some_and(|age| age >= ORPHAN_GRACE);
        if orphan && old_enough {
            std::fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Run a sweep and record the outcome in the shared status (and the DB, for restarts).
pub fn run_and_record(state: &Shared, now: i64) -> Result<Report, String> {
    let result = run_once(state, now);
    {
        let mut st = state.janitor.lock().unwrap_or_else(|e| e.into_inner());
        st.runs += 1;
        st.last_run_at = Some(now);
        match &result {
            Ok(report) => {
                st.last_ok = Some(true);
                st.last_error = None;
                st.last_report = Some(report.clone());
            }
            Err(e) => {
                st.last_ok = Some(false);
                st.last_error = Some(e.clone());
            }
        }
    }
    if let Ok(report) = &result {
        let _ = state.db.meta_set("janitor_last_run", &now.to_string());
        if let Ok(json) = serde_json::to_string(report) {
            let _ = state.db.meta_set("janitor_last_report", &json);
        }
    }
    result
}

/// Background loop: sweep now, then every `janitor_interval_secs`.
pub async fn spawn(state: Shared) {
    let interval = Duration::from_secs(state.cfg.janitor_interval_secs);
    loop {
        let st = state.clone();
        match tokio::task::spawn_blocking(move || run_and_record(&st, now_secs())).await {
            Ok(Ok(report)) => tracing::info!(?report, "janitor sweep finished"),
            Ok(Err(e)) => tracing::error!("janitor sweep failed: {e}"),
            Err(e) => tracing::error!("janitor task panicked: {e}"),
        }
        tokio::time::sleep(interval).await;
    }
}
