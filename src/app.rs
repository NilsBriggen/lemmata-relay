//! Shared application state, router assembly and cross-cutting middleware.

use crate::config::{Config, MAX_CRASH_BYTES, MAX_SHARE_BYTES};
use crate::db::Db;
use crate::error::ApiError;
use crate::janitor::JanitorStatus;
use crate::ratelimit::{Class, RateLimiter};
use crate::{admin, crashes, health, shares, ui};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Request};
use axum::http::{header, request::Parts, HeaderName, HeaderValue};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub struct AppState {
    pub cfg: Config,
    pub db: Db,
    pub limiter: RateLimiter,
    pub started: Instant,
    pub janitor: Mutex<JanitorStatus>,
}

pub type Shared = Arc<AppState>;

impl AppState {
    /// Create the data directories, open (and migrate) the database.
    pub fn new(cfg: Config) -> std::io::Result<Shared> {
        std::fs::create_dir_all(cfg.data_dir.join("blobs"))?;
        std::fs::create_dir_all(cfg.data_dir.join("symbols"))?;
        let db = Db::open(&cfg.data_dir.join("db.sqlite")).map_err(std::io::Error::other)?;
        let limiter = RateLimiter::new(cfg.rate.clone());
        let janitor = Mutex::new(JanitorStatus::restore(&db, cfg.janitor_interval_secs));
        Ok(Arc::new(Self {
            cfg,
            db,
            limiter,
            started: Instant::now(),
            janitor,
        }))
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.cfg.data_dir.join("blobs")
    }

    pub fn symbols_dir(&self) -> PathBuf {
        self.cfg.data_dir.join("symbols")
    }

    pub fn blob_path(&self, share_id: &str) -> PathBuf {
        self.blobs_dir().join(format!("{share_id}.enc"))
    }

    /// Take a rate-limit token or fail with `429`.
    pub fn rate_limit(&self, class: Class, ip: &ClientIp) -> Result<(), ApiError> {
        self.limiter
            .check(class, &ip.0)
            .map_err(|retry_after| ApiError::TooManyRequests { retry_after })
    }
}

/// Best-effort client address for rate limiting (never stored, never logged).
pub struct ClientIp(pub String);

impl FromRequestParts<Shared> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &Shared) -> Result<Self, Infallible> {
        if state.cfg.trust_proxy {
            // The proxy appends the address it saw; earlier entries are client-controlled.
            let forwarded = parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').map(str::trim).find(|s| !s.is_empty()))
                .map(str::to_string);
            if let Some(ip) = forwarded {
                return Ok(ClientIp(ip));
            }
        }
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        Ok(ClientIp(peer))
    }
}

const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
img-src 'self' data: blob:; connect-src 'self'; worker-src 'self' blob:; font-src 'self' data:; \
frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let is_html = h
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    let mut set = |name: HeaderName, value: &'static str| {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    };
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::REFERRER_POLICY, "no-referrer");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(HeaderName::from_static("cross-origin-opener-policy"), "same-origin");
    if is_html {
        set(header::CONTENT_SECURITY_POLICY, CSP);
    }
    set(header::CACHE_CONTROL, "no-store");
    resp
}

async fn not_found() -> Response {
    ApiError::NotFound.into_response()
}

pub fn build_app(state: Shared) -> Router {
    let share_limit = DefaultBodyLimit::max(MAX_SHARE_BYTES);
    Router::new()
        .route("/api/v1/health", get(health::health))
        .route(
            "/api/v1/crashes",
            post(crashes::submit).layer(DefaultBodyLimit::max(MAX_CRASH_BYTES)),
        )
        .route("/api/v1/shares", post(shares::create).layer(share_limit))
        .route(
            "/api/v1/shares/{id}",
            get(shares::meta)
                .delete(shares::revoke)
                .merge(axum::routing::put(shares::refresh).layer(share_limit)),
        )
        .route("/api/v1/shares/{id}/blob", get(shares::blob))
        .route(
            "/api/v1/shares/{id}/comments",
            get(shares::list_comments).post(shares::post_comment),
        )
        .nest("/api/v1/admin", admin::api_router(state.cfg.max_symbol_bytes))
        .nest("/admin/api", admin::api_router(state.cfg.max_symbol_bytes))
        .merge(ui::router())
        .fallback(not_found)
        // Everything not overridden above is small JSON.
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}
