//! Disk accounting (the hard cap) and `GET /api/v1/health`.

use crate::app::Shared;
use crate::error::{ApiError, ApiResult};
use crate::util::now_secs;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub shares_bytes: u64,
    pub symbols_bytes: u64,
    pub db_bytes: u64,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.shares_bytes + self.symbols_bytes + self.db_bytes
    }
}

/// Bytes the relay is responsible for: share blobs, stored symbols, the database and its WAL.
pub fn usage(state: &Shared) -> ApiResult<Usage> {
    let (shares, symbols): (i64, i64) = state.db.with(|c| {
        let shares = c.query_row("SELECT COALESCE(SUM(blob_size), 0) FROM shares", [], |r| r.get(0))?;
        // only the index is on disk; `size` is the uploaded debug file's (informational)
        let symbols = c.query_row("SELECT COALESCE(SUM(cache_size), 0) FROM symbols", [], |r| r.get(0))?;
        Ok((shares, symbols))
    })?;
    Ok(Usage {
        shares_bytes: shares.max(0) as u64,
        symbols_bytes: symbols.max(0) as u64,
        db_bytes: state.db.file_bytes(),
    })
}

/// Refuse (`507`) a write of `incoming` bytes that would push usage past the disk cap.
pub fn ensure_room(state: &Shared, incoming: u64) -> ApiResult<()> {
    let used = usage(state)?.total();
    if used.saturating_add(incoming) > state.cfg.disk_cap_bytes {
        return Err(ApiError::InsufficientStorage);
    }
    Ok(())
}

/// Everything `/api/v1/health` reports. `Err` when the database is down.
pub fn snapshot(state: &Shared) -> ApiResult<Value> {
    let now = now_secs();
    let uptime = state.started.elapsed().as_secs();
    let janitor = state.janitor.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let usage = usage(state)?;
    let cap = state.cfg.disk_cap_bytes;
    let used_percent = if cap == 0 {
        100.0
    } else {
        usage.total() as f64 * 100.0 / cap as f64
    };
    // After the first full interval the janitor must have run at least once, else something is stuck.
    let janitor_stale = uptime > janitor.interval_secs * 2
        && janitor
            .last_run_at
            .is_none_or(|t| now - t > (janitor.interval_secs * 2) as i64);
    let degraded = used_percent >= 90.0 || janitor.last_ok == Some(false) || janitor_stale;
    Ok(json!({
        "status": if degraded { "degraded" } else { "ok" },
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": uptime,
        "disk": {
            "cap_bytes": cap,
            "used_bytes": usage.total(),
            "used_percent": (used_percent * 100.0).round() / 100.0,
            "shares_bytes": usage.shares_bytes,
            "symbols_bytes": usage.symbols_bytes,
            "db_bytes": usage.db_bytes,
        },
        "janitor": janitor,
    }))
}

/// `GET /api/v1/health` — 200 while the database answers (even when degraded), 503 otherwise.
pub async fn health(State(state): State<Shared>) -> (StatusCode, Json<Value>) {
    match snapshot(&state) {
        Ok(body) => (StatusCode::OK, Json(body)),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "error",
                "uptime_seconds": state.started.elapsed().as_secs(),
                "error": "database unavailable",
            })),
        ),
    }
}

// ------------------------------------------------------------------------------------------
// host-side ops status (admin only, never on the public health endpoint)
// ------------------------------------------------------------------------------------------

/// The host's ops scripts (`ops/relay-*.sh`, root, from cron) drop one small JSON file per job into
/// `<data>/ops-status/`. The relay only ever reads them; they hold no secrets and no user data.
pub const OPS_STATUS_DIR: &str = "ops-status";
/// A status file larger than this is ignored (the scripts write well under 2 KB).
pub const MAX_OPS_STATUS_BYTES: u64 = 16 * 1024;

/// (file stem, JSON key, how old the last *success* may be before it counts as stale)
const OPS_CHECKS: [(&str, &str, i64); 3] = [
    // daily backup at 01:30 UTC: a missed night shows up as stale
    ("backup", "backup", 26 * 3600),
    // weekly restore test on Sundays
    ("restore-test", "restore_test", 8 * 86_400),
    // monitor runs every 5 minutes
    ("monitor", "monitor", 15 * 60),
];

type OpsFile = Result<serde_json::Map<String, Value>, &'static str>;

fn read_ops_file(path: &Path) -> Option<OpsFile> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(Err("unreadable")),
    };
    if !meta.is_file() || meta.len() > MAX_OPS_STATUS_BYTES {
        return Some(Err("not a small regular file"));
    }
    let parsed = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    Some(match parsed {
        Some(Value::Object(m)) => Ok(m),
        _ => Err("not a JSON object"),
    })
}

fn severity(state: &str) -> u8 {
    match state {
        "failed" => 3,
        "stale" => 2,
        "unknown" => 1,
        _ => 0,
    }
}

/// Read and judge the ops status files as of `now`. Every check becomes
/// `{"state": "ok"|"failed"|"stale"|"unknown", "age_seconds", "max_age_seconds", ...file fields}`:
/// `failed` when the last run failed, `stale` when the last success is too old, `unknown` when the
/// job has never reported. The top-level `state` is the worst of the three.
pub fn ops_status(data_dir: &Path, now: i64) -> Value {
    let dir = data_dir.join(OPS_STATUS_DIR);
    let mut out = serde_json::Map::new();
    let mut overall = "ok";
    for (stem, key, max_age) in OPS_CHECKS {
        let entry = match read_ops_file(&dir.join(format!("{stem}.json"))) {
            None => json!({ "state": "unknown", "max_age_seconds": max_age }),
            Some(Err(why)) => json!({ "state": "failed", "error": why, "max_age_seconds": max_age }),
            Some(Ok(mut m)) => {
                let ok = m.get("ok").and_then(Value::as_bool);
                let age = m.get("last_ok_at").and_then(Value::as_i64).map(|t| (now - t).max(0));
                let state = match (ok, age) {
                    (Some(false), _) => "failed",
                    (_, None) => "unknown",
                    (_, Some(a)) if a > max_age => "stale",
                    _ => "ok",
                };
                m.insert("state".into(), json!(state));
                m.insert("age_seconds".into(), json!(age));
                m.insert("max_age_seconds".into(), json!(max_age));
                Value::Object(m)
            }
        };
        let state = match entry["state"].as_str() {
            Some("failed") => "failed",
            Some("stale") => "stale",
            Some("ok") => "ok",
            _ => "unknown",
        };
        if severity(state) > severity(overall) {
            overall = state;
        }
        out.insert(key.into(), entry);
    }
    out.insert("state".into(), json!(overall));
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_total_adds_up() {
        let u = Usage {
            shares_bytes: 1,
            symbols_bytes: 2,
            db_bytes: 3,
        };
        assert_eq!(u.total(), 6);
    }

    fn write(dir: &Path, name: &str, body: &str) {
        let d = dir.join(OPS_STATUS_DIR);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(name), body).unwrap();
    }

    #[test]
    fn ops_status_is_unknown_until_the_scripts_report() {
        let dir = tempfile::tempdir().unwrap();
        let s = ops_status(dir.path(), 1_000_000);
        assert_eq!(s["state"], "unknown");
        for k in ["backup", "restore_test", "monitor"] {
            assert_eq!(s[k]["state"], "unknown", "{k}");
        }
    }

    #[test]
    fn ops_status_judges_failures_and_staleness() {
        let dir = tempfile::tempdir().unwrap();
        let now = 10_000_000;
        write(
            dir.path(),
            "backup.json",
            &format!(r#"{{"ok":true,"last_ok_at":{},"stamp":"x"}}"#, now - 3600),
        );
        write(
            dir.path(),
            "restore-test.json",
            &format!(r#"{{"ok":true,"last_ok_at":{}}}"#, now - 9 * 86_400),
        );
        write(
            dir.path(),
            "monitor.json",
            &format!(r#"{{"ok":true,"last_ok_at":{}}}"#, now - 60),
        );
        let s = ops_status(dir.path(), now);
        assert_eq!(s["backup"]["state"], "ok");
        assert_eq!(s["backup"]["age_seconds"], 3600);
        assert_eq!(s["backup"]["stamp"], "x", "file fields are passed through");
        assert_eq!(s["restore_test"]["state"], "stale");
        assert_eq!(s["monitor"]["state"], "ok");
        assert_eq!(s["state"], "stale");

        // a failed last run wins over an older success
        write(
            dir.path(),
            "backup.json",
            &format!(r#"{{"ok":false,"last_ok_at":{},"error":"disk"}}"#, now - 3600),
        );
        let s = ops_status(dir.path(), now);
        assert_eq!(s["backup"]["state"], "failed");
        assert_eq!(s["state"], "failed");
    }

    #[test]
    fn ops_status_rejects_garbage_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "backup.json", "not json");
        write(
            dir.path(),
            "monitor.json",
            &" ".repeat(MAX_OPS_STATUS_BYTES as usize + 1),
        );
        write(dir.path(), "restore-test.json", "[1,2]");
        let s = ops_status(dir.path(), 1);
        assert_eq!(s["backup"]["state"], "failed");
        assert_eq!(s["monitor"]["state"], "failed");
        assert_eq!(s["restore_test"]["error"], "not a JSON object");
    }
}
