//! Admin JSON API, mounted at `/admin/api/*` (dashboard, same-origin so Basic auth carries over)
//! and `/api/v1/admin/*` (CLI / CI). The dashboard itself is served by `ui.rs`.

use crate::app::Shared;
use crate::auth::AdminAuth;
use crate::error::{ApiError, ApiResult};
use crate::{janitor, shares, symbols};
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
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_crashes(
    State(state): State<Shared>,
    _auth: AdminAuth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    if let Some(s) = q.status.as_deref() {
        if !matches!(s, "new" | "triaged" | "fixed") {
            return Err(ApiError::bad("status must be new, triaged or fixed"));
        }
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    let (groups, total): (Vec<Value>, i64) = state.db.with(|c| {
        let mut stmt = c.prepare(
            "SELECT g.id, g.title, g.panic_location, g.status, g.count, g.first_seen, g.last_seen, g.last_version,
                    COALESCE((SELECT symbolicated FROM crashes WHERE group_id = g.id
                              ORDER BY received_at DESC, rowid DESC LIMIT 1), 0)
             FROM crash_groups g
             WHERE (?1 IS NULL OR g.status = ?1)
             ORDER BY g.last_seen DESC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt.query_map(params![q.status, limit, offset], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?,
                "panic_location": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?,
                "count": r.get::<_, i64>(4)?, "first_seen": r.get::<_, i64>(5)?,
                "last_seen": r.get::<_, i64>(6)?, "last_version": r.get::<_, String>(7)?,
                "symbolicated": r.get::<_, i64>(8)? != 0,
            }))
        })?;
        let groups = rows.collect::<Result<Vec<_>, _>>()?;
        let total = c.query_row(
            "SELECT COUNT(*) FROM crash_groups WHERE (?1 IS NULL OR status = ?1)",
            params![q.status],
            |r| r.get(0),
        )?;
        Ok((groups, total))
    })?;
    Ok(Json(json!({ "groups": groups, "total": total })))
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
