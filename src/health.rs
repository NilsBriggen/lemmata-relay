//! Disk accounting (the hard cap) and `GET /api/v1/health`.

use crate::app::Shared;
use crate::error::{ApiError, ApiResult};
use crate::util::now_secs;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};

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
        let symbols = c.query_row("SELECT COALESCE(SUM(size + cache_size), 0) FROM symbols", [], |r| {
            r.get(0)
        })?;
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

/// `GET /api/v1/health` — 200 while the database answers (even when degraded), 503 otherwise.
pub async fn health(State(state): State<Shared>) -> (StatusCode, Json<Value>) {
    let now = now_secs();
    let uptime = state.started.elapsed().as_secs();
    let janitor = state.janitor.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let usage = match usage(&state) {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "error", "uptime_seconds": uptime, "error": "database unavailable" })),
            )
        }
    };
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
    (
        StatusCode::OK,
        Json(json!({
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
        })),
    )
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
}
