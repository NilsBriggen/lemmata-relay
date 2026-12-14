//! Admin JSON API, mounted at `/admin/api/*` (dashboard, same-origin so Basic auth carries over)
//! and `/api/v1/admin/*` (CLI / CI). The dashboard itself is served by `ui.rs`.

use crate::app::Shared;
use crate::auth::AdminAuth;
use crate::error::{ApiError, ApiResult};
use crate::{health, janitor, shares, symbols};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};

pub fn api_router(max_symbol_bytes: usize) -> Router<Shared> {
    Router::new()
        .route("/crashes", get(list_crashes))
        .route("/crashes/versions", get(crash_versions))
        .route("/health", get(admin_health))
        .route(
            "/crashes/{gid}",
            get(crash_detail).patch(set_status).delete(delete_group),
        )
        .route("/crashes/{gid}/reports/{cid}", delete(delete_report))
        .route(
            "/symbols",
            get(list_symbols)
                .post(symbols::upload)
                .layer(DefaultBodyLimit::max(max_symbol_bytes)),
        )
        .route("/symbols/{version}/{target}", delete(delete_symbols))
        .route("/shares", get(list_shares))
        .route("/shares/{id}", delete(revoke_share))
        .route("/janitor/run", post(run_janitor))
}

#[derive(Deserialize)]
pub struct ListQuery {
    status: Option<String>,
    version: Option<String>,
    os: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// Crash filters shared by the group list and the per-version rollup. Empty means "any".
struct CrashFilter {
    status: Option<String>,
    version: Option<String>,
    os: Option<String>,
}

impl CrashFilter {
    fn parse(status: Option<String>, version: Option<String>, os: Option<String>) -> ApiResult<Self> {
        let nonempty = |v: Option<String>| v.filter(|s| !s.is_empty());
        let (status, version, os) = (nonempty(status), nonempty(version), nonempty(os));
        if let Some(s) = status.as_deref() {
            if !matches!(s, "new" | "triaged" | "fixed") {
                return Err(ApiError::bad("status must be new, triaged or fixed"));
            }
        }
        // the same shape crash ingest accepts, so a filter can never match more than it says
        if version
            .as_deref()
            .is_some_and(|v| !crate::util::is_path_component(v, 64))
        {
            return Err(ApiError::bad("invalid version"));
        }
        if os.as_deref().is_some_and(|o| o.len() > 64) {
            return Err(ApiError::bad("invalid os"));
        }
        Ok(Self { status, version, os })
    }
}

/// `json_group_array(...)` text from SQLite back into a JSON array (empty on anything odd).
fn json_array(text: Option<String>) -> Value {
    text.and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(Value::is_array)
        .unwrap_or_else(|| json!([]))
}

async fn list_crashes(
    State(state): State<Shared>,
    _auth: AdminAuth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let f = CrashFilter::parse(q.status, q.version, q.os)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    // A group matches a version/OS filter when at least one of its kept reports does; `matched`
    // counts those reports. ?1 status, ?4 version, ?5 os.
    const MATCH: &str = "(?4 IS NULL OR c.version = ?4) AND (?5 IS NULL OR c.os = ?5)";
    let (groups, total): (Vec<Value>, i64) = state.db.with(|c| {
        let mut stmt = c.prepare(&format!(
            "SELECT g.id, g.title, g.panic_location, g.status, g.count, g.first_seen, g.last_seen, g.last_version,
                    COALESCE((SELECT symbolicated FROM crashes WHERE group_id = g.id
                              ORDER BY received_at DESC, rowid DESC LIMIT 1), 0),
                    (SELECT COUNT(*) FROM crashes c WHERE c.group_id = g.id AND {MATCH}),
                    (SELECT json_group_array(DISTINCT c.version) FROM crashes c WHERE c.group_id = g.id),
                    (SELECT json_group_array(DISTINCT c.os) FROM crashes c WHERE c.group_id = g.id)
             FROM crash_groups g
             WHERE (?1 IS NULL OR g.status = ?1)
               AND ((?4 IS NULL AND ?5 IS NULL)
                    OR EXISTS (SELECT 1 FROM crashes c WHERE c.group_id = g.id AND {MATCH}))
             ORDER BY g.last_seen DESC LIMIT ?2 OFFSET ?3"
        ))?;
        let rows = stmt.query_map(params![f.status, limit, offset, f.version, f.os], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?,
                "panic_location": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?,
                "count": r.get::<_, i64>(4)?, "first_seen": r.get::<_, i64>(5)?,
                "last_seen": r.get::<_, i64>(6)?, "last_version": r.get::<_, String>(7)?,
                "symbolicated": r.get::<_, i64>(8)? != 0,
                "matched_reports": r.get::<_, i64>(9)?,
                "versions": json_array(r.get(10)?),
                "os": json_array(r.get(11)?),
            }))
        })?;
        let groups = rows.collect::<Result<Vec<_>, _>>()?;
        let total = c.query_row(
            &format!(
                "SELECT COUNT(*) FROM crash_groups g
                 WHERE (?1 IS NULL OR g.status = ?1)
                   AND ((?4 IS NULL AND ?5 IS NULL)
                        OR EXISTS (SELECT 1 FROM crashes c WHERE c.group_id = g.id AND {MATCH}))"
            ),
            // ?2/?3 are unused here but keep the numbering identical to the list query
            params![f.status, 0, 0, f.version, f.os],
            |r| r.get(0),
        )?;
        Ok((groups, total))
    })?;
    Ok(Json(json!({ "groups": groups, "total": total })))
}

#[derive(Deserialize)]
pub struct VersionsQuery {
    status: Option<String>,
    os: Option<String>,
}

/// Newest release first: numeric dot/dash components compare as numbers ("4.10.0" > "4.9.1"),
/// anything else as text.
fn version_key(v: &str) -> Vec<(u64, String)> {
    v.split(['.', '-', '+'])
        .map(|p| match p.parse::<u64>() {
            Ok(n) => (n, String::new()),
            Err(_) => (0, p.to_string()),
        })
        .collect()
}

/// `GET /crashes/versions` — crash reports rolled up per app version (optionally only groups in
/// one status / reports from one OS), plus the values the dashboard's filters can offer.
async fn crash_versions(
    State(state): State<Shared>,
    _auth: AdminAuth,
    Query(q): Query<VersionsQuery>,
) -> ApiResult<Json<Value>> {
    let f = CrashFilter::parse(q.status, None, q.os)?;
    let (mut versions, os_values, version_values) = state.db.with(|c| {
        let mut stmt = c.prepare(
            "SELECT c.version, COUNT(*), COUNT(DISTINCT c.group_id), MIN(c.received_at), MAX(c.received_at),
                    json_group_array(DISTINCT c.os),
                    COUNT(DISTINCT CASE WHEN g.status = 'new'     THEN g.id END),
                    COUNT(DISTINCT CASE WHEN g.status = 'triaged' THEN g.id END),
                    COUNT(DISTINCT CASE WHEN g.status = 'fixed'   THEN g.id END),
                    SUM(c.symbolicated)
             FROM crashes c JOIN crash_groups g ON g.id = c.group_id
             WHERE (?1 IS NULL OR g.status = ?1) AND (?2 IS NULL OR c.os = ?2)
             GROUP BY c.version
             LIMIT 1000",
        )?;
        let versions = stmt
            .query_map(params![f.status, f.os], |r| {
                Ok(json!({
                    "version": r.get::<_, String>(0)?,
                    "reports": r.get::<_, i64>(1)?, "groups": r.get::<_, i64>(2)?,
                    "first_seen": r.get::<_, i64>(3)?, "last_seen": r.get::<_, i64>(4)?,
                    "os": json_array(r.get(5)?),
                    "groups_by_status": {
                        "new": r.get::<_, i64>(6)?, "triaged": r.get::<_, i64>(7)?, "fixed": r.get::<_, i64>(8)?,
                    },
                    "symbolicated_reports": r.get::<_, i64>(9)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let distinct = |sql: &str| -> rusqlite::Result<Vec<String>> {
            let mut stmt = c.prepare(sql)?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect()
        };
        let os_values = distinct("SELECT DISTINCT os FROM crashes ORDER BY os LIMIT 100")?;
        let version_values = distinct("SELECT DISTINCT version FROM crashes LIMIT 1000")?;
        Ok((versions, os_values, version_values))
    })?;
    versions.sort_by_cached_key(|v| std::cmp::Reverse(version_key(v["version"].as_str().unwrap_or(""))));
    let mut version_values = version_values;
    version_values.sort_by_cached_key(|v| std::cmp::Reverse(version_key(v)));
    Ok(Json(json!({
        "versions": versions,
        "filters": { "versions": version_values, "os": os_values, "status": ["new", "triaged", "fixed"] },
    })))
}

/// `GET /health` (admin) — the public health snapshot plus what only the operator should see:
/// host-side backup / restore-test / monitor status and the limits this instance enforces.
async fn admin_health(State(state): State<Shared>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    use crate::config::{
        CRASH_RETENTION_DAYS, MAX_COMMENTS_PER_SHARE, MAX_COMMENT_BYTES, MAX_CRASH_BYTES, MAX_REPORTS_PER_GROUP,
        MAX_SHARE_BYTES,
    };
    let service =
        health::snapshot(&state).unwrap_or_else(|_| json!({ "status": "error", "error": "database unavailable" }));
    let st = state.clone();
    let ops = tokio::task::spawn_blocking(move || health::ops_status(&st.cfg.data_dir, crate::util::now_secs()))
        .await
        .map_err(ApiError::internal)?;
    let rate = |l: crate::config::Limit| json!({ "burst": l.burst, "per_hour": l.per_hour });
    let r = &state.cfg.rate;
    Ok(Json(json!({
        "service": service,
        "ops": ops,
        "limits": {
            "max_crash_bytes": MAX_CRASH_BYTES,
            "max_share_bytes": MAX_SHARE_BYTES,
            "max_comment_bytes": MAX_COMMENT_BYTES,
            "max_comments_per_share": MAX_COMMENTS_PER_SHARE,
            "max_symbol_bytes": state.cfg.max_symbol_bytes,
            "disk_cap_bytes": state.cfg.disk_cap_bytes,
            "crash_retention_days": CRASH_RETENTION_DAYS,
            "max_reports_per_group": MAX_REPORTS_PER_GROUP,
            "share_ttl_days": shares::ALLOWED_TTL_DAYS,
            "default_share_ttl_days": shares::DEFAULT_TTL_DAYS,
            "rate_limits": { "crash": rate(r.crash), "share_write": rate(r.share_write), "comment": rate(r.comment) },
        },
    })))
}

async fn crash_detail(
    State(state): State<Shared>,
    _auth: AdminAuth,
    Path(gid): Path<String>,
) -> ApiResult<Json<Value>> {
    let detail = state.db.with(|c| {
        let group = c.query_row(
            "SELECT id, title, panic_location, status, count, first_seen, last_seen, last_version
             FROM crash_groups WHERE id = ?1",
            [&gid],
            |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?,
                    "panic_location": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?,
                    "count": r.get::<_, i64>(4)?, "first_seen": r.get::<_, i64>(5)?,
                    "last_seen": r.get::<_, i64>(6)?, "last_version": r.get::<_, String>(7)?,
                }))
            },
        );
        let group = match group {
            Ok(g) => g,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut stmt = c.prepare(
            "SELECT id, received_at, version, os, arch, target, panic_location, message, backtrace,
                    symbolicated_backtrace, symbolicated, app_log_tail
             FROM crashes WHERE group_id = ?1 ORDER BY received_at DESC, rowid DESC LIMIT 50",
        )?;
        let reports = stmt
            .query_map([&gid], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?, "received_at": r.get::<_, i64>(1)?,
                    "version": r.get::<_, String>(2)?, "os": r.get::<_, String>(3)?,
                    "arch": r.get::<_, String>(4)?, "target": r.get::<_, String>(5)?,
                    "panic_location": r.get::<_, String>(6)?, "message": r.get::<_, String>(7)?,
                    "backtrace": r.get::<_, String>(8)?,
                    "symbolicated_backtrace": r.get::<_, Option<String>>(9)?,
                    "symbolicated": r.get::<_, i64>(10)? != 0,
                    "app_log_tail": r.get::<_, String>(11)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(json!({ "group": group, "reports": reports })))
    })?;
    detail.map(Json).ok_or(ApiError::NotFound)
}

#[derive(Deserialize)]
struct StatusBody {
    status: String,
}

async fn set_status(
    State(state): State<Shared>,
    _auth: AdminAuth,
    Path(gid): Path<String>,
    Json(body): Json<StatusBody>,
) -> ApiResult<Json<Value>> {
    if !matches!(body.status.as_str(), "new" | "triaged" | "fixed") {
        return Err(ApiError::bad("status must be new, triaged or fixed"));
    }
    let n = state.db.with(|c| {
        c.execute(
            "UPDATE crash_groups SET status = ?2 WHERE id = ?1",
            params![gid, body.status],
        )
    })?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(Json(json!({ "id": gid, "status": body.status })))
}

async fn delete_group(State(state): State<Shared>, _auth: AdminAuth, Path(gid): Path<String>) -> ApiResult<StatusCode> {
    let n = state
        .db
        .with(|c| c.execute("DELETE FROM crash_groups WHERE id = ?1", [&gid]))?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_report(
    State(state): State<Shared>,
    _auth: AdminAuth,
    Path((gid, cid)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let n = state
        .db
        .with(|c| c.execute("DELETE FROM crashes WHERE id = ?2 AND group_id = ?1", params![gid, cid]))?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_symbols(State(state): State<Shared>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    let rows: Vec<Value> = state.db.with(|c| {
        let mut stmt = c.prepare(
            "SELECT version, target, name, debug_id, size, cache_size, uploaded_at
             FROM symbols ORDER BY uploaded_at DESC, version, target, name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "version": r.get::<_, String>(0)?, "target": r.get::<_, String>(1)?,
                "name": r.get::<_, String>(2)?, "debug_id": r.get::<_, String>(3)?,
                "size": r.get::<_, i64>(4)?, "cache_size": r.get::<_, i64>(5)?,
                "uploaded_at": r.get::<_, i64>(6)?,
            }))
        })?;
        rows.collect()
    })?;
    Ok(Json(json!({ "symbols": rows })))
}

async fn delete_symbols(
    State(state): State<Shared>,
    _auth: AdminAuth,
    Path((version, target)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    if !crate::util::is_path_component(&version, 64) || !crate::util::is_path_component(&target, 64) {
        return Err(ApiError::NotFound);
    }
    let n = state.db.with(|c| {
        c.execute(
            "DELETE FROM symbols WHERE version = ?1 AND target = ?2",
            params![version, target],
        )
    })?;
    symbols::delete_files(&state.symbols_dir(), &version, &target)?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_shares(State(state): State<Shared>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "shares": shares::list_for_admin(&state)? })))
}

async fn revoke_share(State(state): State<Shared>, _auth: AdminAuth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    if shares::delete_share(&state, &id)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

async fn run_janitor(State(state): State<Shared>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    let st = state.clone();
    let report = tokio::task::spawn_blocking(move || janitor::run_and_record(&st, crate::util::now_secs()))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::Internal(format!("janitor failed: {e}")))?;
    Ok(Json(json!({ "report": report })))
}
