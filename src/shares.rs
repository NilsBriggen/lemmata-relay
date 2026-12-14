//! Zero-knowledge "Share for Review": the server stores opaque ciphertext and never sees a key.
//!
//! Wire format and key derivation are documented in `docs/CRYPTO.md`.

use crate::app::{ClientIp, Shared};
use crate::auth;
use crate::config::{MAX_COMMENTS_PER_SHARE, MAX_COMMENT_BYTES, MAX_SHARE_BYTES};
use crate::error::{ApiError, ApiResult};
use crate::health;
use crate::ratelimit::Class;
use crate::util::{b64_decode, b64_encode, now_secs, random_token, secret_eq, sha256_hex};
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

pub const ALLOWED_TTL_DAYS: [i64; 4] = [1, 7, 14, 30];
pub const DEFAULT_TTL_DAYS: i64 = 14;
/// AES-GCM nonce length in bytes.
const NONCE_LEN: usize = 12;
/// AES-GCM authentication tag; a ciphertext shorter than this cannot be valid.
const TAG_LEN: usize = 16;

#[derive(Debug, Clone)]
pub struct ShareRow {
    pub id: String,
    pub owner_hash: String,
    pub revision: i64,
    pub ttl_days: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub expires_at: i64,
    pub blob_size: i64,
    pub nonce: String,
    pub password_salt: Option<String>,
}

const SHARE_COLS: &str =
    "id, owner_hash, revision, ttl_days, created_at, updated_at, expires_at, blob_size, nonce, password_salt";

fn row_to_share(r: &rusqlite::Row<'_>) -> rusqlite::Result<ShareRow> {
    Ok(ShareRow {
        id: r.get(0)?,
        owner_hash: r.get(1)?,
        revision: r.get(2)?,
        ttl_days: r.get(3)?,
        created_at: r.get(4)?,
        updated_at: r.get(5)?,
        expires_at: r.get(6)?,
        blob_size: r.get(7)?,
        nonce: r.get(8)?,
        password_salt: r.get(9)?,
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// A live (existing, unexpired) share. Expired-but-not-yet-swept shares read as gone.
fn load_live(state: &Shared, id: &str, now: i64) -> ApiResult<ShareRow> {
    if !valid_id(id) {
        return Err(ApiError::NotFound);
    }
    let row = state.db.with(|c| {
        c.query_row(
            &format!("SELECT {SHARE_COLS} FROM shares WHERE id = ?1"),
            [id],
            row_to_share,
        )
        .optional()
    })?;
    match row {
        Some(r) if r.expires_at > now => Ok(r),
        _ => Err(ApiError::NotFound),
    }
}

fn load_owned(state: &Shared, id: &str, headers: &HeaderMap, now: i64) -> ApiResult<ShareRow> {
    let token = auth::bearer(headers).ok_or(ApiError::Unauthorized { challenge: false })?;
    let row = load_live(state, id, now)?;
    if !secret_eq(&sha256_hex(token.as_bytes()), &row.owner_hash) {
        return Err(ApiError::Forbidden("invalid owner token"));
    }
    Ok(row)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn parse_ttl(headers: &HeaderMap, default: i64) -> ApiResult<i64> {
    match header_str(headers, "x-ttl-days") {
        None => Ok(default),
        Some(v) => v
            .parse::<i64>()
            .ok()
            .filter(|d| ALLOWED_TTL_DAYS.contains(d))
            .ok_or_else(|| ApiError::bad("X-Ttl-Days must be one of 1, 7, 14, 30")),
    }
}

fn parse_nonce(headers: &HeaderMap) -> ApiResult<String> {
    let raw = header_str(headers, "x-nonce").ok_or_else(|| ApiError::bad("X-Nonce header required"))?;
    match b64_decode(raw) {
        Some(n) if n.len() == NONCE_LEN => Ok(b64_encode(&n)),
        _ => Err(ApiError::bad("X-Nonce must be 12 bytes, base64url")),
    }
}

fn parse_salt(headers: &HeaderMap) -> ApiResult<Option<String>> {
    let Some(raw) = header_str(headers, "x-password-salt") else {
        return Ok(None);
    };
    match b64_decode(raw) {
        Some(s) if (8..=64).contains(&s.len()) => Ok(Some(b64_encode(&s))),
        _ => Err(ApiError::bad("X-Password-Salt must be 8-64 bytes, base64url")),
    }
}

fn check_blob(body: &Bytes) -> ApiResult<()> {
    if body.len() > MAX_SHARE_BYTES {
        return Err(ApiError::PayloadTooLarge("share exceeds 25 MB".into()));
    }
    if body.len() < TAG_LEN {
        return Err(ApiError::bad("ciphertext too short"));
    }
    Ok(())
}

/// Write `data` to `path` via a temp file in the same directory, so readers never see half a blob.
async fn write_blob(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = tokio::fs::File::create(&tmp).await?;
    f.write_all(data).await?;
    f.sync_data().await?;
    drop(f);
    tokio::fs::rename(&tmp, path).await
}

/// `POST /api/v1/shares` — body is the ciphertext; metadata travels in headers.
pub async fn create(
    State(state): State<Shared>,
    ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    state.rate_limit(Class::ShareWrite, &ip)?;
    check_blob(&body)?;
    let ttl_days = parse_ttl(&headers, DEFAULT_TTL_DAYS)?;
    let nonce = parse_nonce(&headers)?;
    let salt = parse_salt(&headers)?;
    health::ensure_room(&state, body.len() as u64)?;

    let now = now_secs();
    let id = random_token::<16>();
    let owner_token = random_token::<32>();
    let expires_at = now + ttl_days * 86_400;

    write_blob(&state.blob_path(&id), &body).await?;
    let inserted = state.db.with(|c| {
        c.execute(
            "INSERT INTO shares(id, owner_hash, revision, ttl_days, created_at, updated_at, expires_at, blob_size, nonce, password_salt)
             VALUES (?1, ?2, 1, ?3, ?4, ?4, ?5, ?6, ?7, ?8)",
            params![id, sha256_hex(owner_token.as_bytes()), ttl_days, now, expires_at, body.len() as i64, nonce, salt],
        )
    });
    if let Err(e) = inserted {
        let _ = tokio::fs::remove_file(state.blob_path(&id)).await;
        return Err(e);
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "share_id": id, "owner_token": owner_token, "revision": 1,
            "expires_at": expires_at, "ttl_days": ttl_days,
        })),
    ))
}

/// `PUT /api/v1/shares/{id}` — owner-authenticated in-place refresh (same link, same key).
pub async fn refresh(
    State(state): State<Shared>,
    ip: ClientIp,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    state.rate_limit(Class::ShareWrite, &ip)?;
    let now = now_secs();
    let share = load_owned(&state, &id, &headers, now)?;
    check_blob(&body)?;
    let nonce = parse_nonce(&headers)?;
    if let Some(salt) = parse_salt(&headers)? {
        if share.password_salt.as_deref() != Some(salt.as_str()) {
            return Err(ApiError::bad("password_salt cannot change on refresh"));
        }
    }
    let ttl_days = parse_ttl(&headers, share.ttl_days)?;
    health::ensure_room(&state, (body.len() as u64).saturating_sub(share.blob_size as u64))?;

    write_blob(&state.blob_path(&id), &body).await?;
    let expires_at = now + ttl_days * 86_400;
    let revision: Option<i64> = state.db.with(|c| {
        c.query_row(
            "UPDATE shares SET revision = revision + 1, ttl_days = ?2, updated_at = ?3, expires_at = ?4,
                    blob_size = ?5, nonce = ?6
             WHERE id = ?1 RETURNING revision",
            params![id, ttl_days, now, expires_at, body.len() as i64, nonce],
            |r| r.get(0),
        )
        .optional()
    })?;
    match revision {
        Some(revision) => Ok(Json(json!({
            "share_id": id, "revision": revision, "expires_at": expires_at, "ttl_days": ttl_days,
        }))),
        None => {
            // revoked while we were writing: do not leave a blob behind
            let _ = tokio::fs::remove_file(state.blob_path(&id)).await;
            Err(ApiError::NotFound)
        }
    }
}

/// Hard-delete a share: blob file, share row and (by cascade) all of its comments.
pub fn delete_share(state: &Shared, id: &str) -> ApiResult<bool> {
    if !valid_id(id) {
        return Ok(false);
    }
    let removed = state.db.with(|c| {
        let n = c.execute("DELETE FROM shares WHERE id = ?1", [id])?;
        if n > 0 {
            // push the freed pages out of the WAL as well
            let _ = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        }
        Ok(n > 0)
    })?;
    match std::fs::remove_file(state.blob_path(id)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(removed)
}

/// `DELETE /api/v1/shares/{id}` — owner-authenticated, immediate.
pub async fn revoke(
    State(state): State<Shared>,
    ip: ClientIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    state.rate_limit(Class::ShareWrite, &ip)?;
    load_owned(&state, &id, &headers, now_secs())?;
    delete_share(&state, &id)?;
    Ok(StatusCode::NO_CONTENT)
}

fn share_json(s: &ShareRow, comment_count: i64) -> Value {
    json!({
        "share_id": s.id, "revision": s.revision, "expires_at": s.expires_at,
        "updated_at": s.updated_at, "size": s.blob_size, "nonce": s.nonce,
        "password_salt": s.password_salt, "comment_count": comment_count,
    })
}

/// `GET /api/v1/shares/{id}` — public metadata (no secrets): what the viewer needs to poll.
pub async fn meta(State(state): State<Shared>, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let share = load_live(&state, &id, now_secs())?;
    let count: i64 = state
        .db
        .with(|c| c.query_row("SELECT COUNT(*) FROM comments WHERE share_id = ?1", [&id], |r| r.get(0)))?;
    Ok(Json(share_json(&share, count)))
}

/// `GET /api/v1/shares/{id}/blob` — the ciphertext, metadata in headers.
pub async fn blob(State(state): State<Shared>, Path(id): Path<String>) -> ApiResult<Response> {
    let share = load_live(&state, &id, now_secs())?;
    let file = match tokio::fs::File::open(state.blob_path(&id)).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ApiError::NotFound),
        Err(e) => return Err(e.into()),
    };
    let mut resp = Response::new(Body::from_stream(ReaderStream::new(file)));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(share.blob_size as u64));
    h.insert("x-revision", HeaderValue::from(share.revision as u64));
    h.insert("x-expires-at", HeaderValue::from(share.expires_at as u64));
    if let Ok(v) = HeaderValue::from_str(&share.nonce) {
        h.insert("x-nonce", v);
    }
    if let Some(v) = share
        .password_salt
        .as_deref()
        .and_then(|s| HeaderValue::from_str(s).ok())
    {
        h.insert("x-password-salt", v);
    }
    Ok(resp)
}

#[derive(Deserialize)]
pub struct NewComment {
    comment_id: String,
    revision: i64,
    nonce: String,
    ciphertext: String,
}

/// `POST /api/v1/shares/{id}/comments` — public (anyone holding the link), rate limited.
pub async fn post_comment(
    State(state): State<Shared>,
    ip: ClientIp,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    state.rate_limit(Class::Comment, &ip)?;
    let c: NewComment =
        serde_json::from_slice(&body).map_err(|e| ApiError::bad(format!("invalid comment JSON: {e}")))?;
    if !valid_id(&c.comment_id) {
        return Err(ApiError::bad("comment_id must be 1-64 characters of [A-Za-z0-9_-]"));
    }
    let nonce = match b64_decode(&c.nonce) {
        Some(n) if n.len() == NONCE_LEN => b64_encode(&n),
        _ => return Err(ApiError::bad("nonce must be 12 bytes, base64url")),
    };
    let ciphertext = match b64_decode(&c.ciphertext) {
        Some(ct) if ct.len() >= TAG_LEN => {
            if ct.len() > MAX_COMMENT_BYTES {
                return Err(ApiError::PayloadTooLarge("comment exceeds 8 KB".into()));
            }
            b64_encode(&ct)
        }
        _ => return Err(ApiError::bad("ciphertext must be base64url, at least 16 bytes")),
    };

    let now = now_secs();
    let share = load_live(&state, &id, now)?;
    if c.revision < 1 || c.revision > share.revision {
        return Err(ApiError::bad("revision out of range"));
    }

    enum Outcome {
        Created(i64),
        Duplicate(i64),
        Full,
    }
    let outcome = state.db.with(|conn| {
        let tx = conn.transaction()?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT seq FROM comments WHERE share_id = ?1 AND comment_id = ?2",
                params![id, c.comment_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(seq) = existing {
            return Ok(Outcome::Duplicate(seq));
        }
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM comments WHERE share_id = ?1", [&id], |r| r.get(0))?;
        if count >= MAX_COMMENTS_PER_SHARE {
            return Ok(Outcome::Full);
        }
        tx.execute(
            "INSERT INTO comments(share_id, comment_id, revision, nonce, ciphertext, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, c.comment_id, c.revision, nonce, ciphertext, now],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Outcome::Created(seq))
    })?;
    match outcome {
        Outcome::Created(seq) => Ok((
            StatusCode::CREATED,
            Json(json!({ "seq": seq, "comment_id": c.comment_id })),
        )
            .into_response()),
        // Retrying a POST must be safe: same comment_id answers with the original sequence number.
        Outcome::Duplicate(seq) => Ok(Json(json!({ "seq": seq, "comment_id": c.comment_id })).into_response()),
        Outcome::Full => Err(ApiError::Conflict(
            "this share has reached its 500 comment limit".into(),
        )),
    }
}

#[derive(Deserialize)]
pub struct SinceQuery {
    since: Option<i64>,
}

/// `GET /api/v1/shares/{id}/comments?since={cursor}` — ciphertext only, oldest first.
pub async fn list_comments(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Query(q): Query<SinceQuery>,
) -> ApiResult<Json<Value>> {
    let share = load_live(&state, &id, now_secs())?;
    let since = q.since.unwrap_or(0).max(0);
    let rows: Vec<Value> = state.db.with(|c| {
        let mut stmt = c.prepare(
            "SELECT seq, comment_id, revision, nonce, ciphertext, created_at FROM comments
             WHERE share_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![id, since, MAX_COMMENTS_PER_SHARE], |r| {
            Ok(json!({
                "seq": r.get::<_, i64>(0)?, "comment_id": r.get::<_, String>(1)?,
                "revision": r.get::<_, i64>(2)?, "nonce": r.get::<_, String>(3)?,
                "ciphertext": r.get::<_, String>(4)?, "created_at": r.get::<_, i64>(5)?,
            }))
        })?;
        rows.collect()
    })?;
    let next_cursor = rows.last().and_then(|r| r["seq"].as_i64()).unwrap_or(since);
    Ok(Json(json!({
        "comments": rows, "next_cursor": next_cursor,
        "revision": share.revision, "expires_at": share.expires_at,
    })))
}

/// Metadata rows for the admin dashboard (no keys, no content, only counts and sizes).
pub fn list_for_admin(state: &Shared) -> ApiResult<Vec<Value>> {
    state.db.with(|c| {
        let mut stmt = c.prepare(
            "SELECT s.id, s.revision, s.blob_size, s.created_at, s.updated_at, s.expires_at,
                    s.password_salt IS NOT NULL,
                    (SELECT COUNT(*) FROM comments WHERE share_id = s.id)
             FROM shares s ORDER BY s.created_at DESC LIMIT 1000",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "share_id": r.get::<_, String>(0)?, "revision": r.get::<_, i64>(1)?,
                "size": r.get::<_, i64>(2)?, "created_at": r.get::<_, i64>(3)?,
                "updated_at": r.get::<_, i64>(4)?, "expires_at": r.get::<_, i64>(5)?,
                "password_protected": r.get::<_, bool>(6)?, "comment_count": r.get::<_, i64>(7)?,
            }))
        })?;
        rows.collect()
    })
}
