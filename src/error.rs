//! One error type for every handler; renders as `{"error": "..."}` JSON.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    /// Missing or wrong credentials. `challenge` asks browsers for HTTP Basic credentials.
    Unauthorized {
        challenge: bool,
    },
    Forbidden(&'static str),
    NotFound,
    Conflict(String),
    PayloadTooLarge(String),
    TooManyRequests {
        retry_after: u64,
    },
    InsufficientStorage,
    Internal(String),
}

impl ApiError {
    pub fn bad(msg: impl Into<String>) -> Self {
        Self::BadRequest(msg.into())
    }
    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!("internal error: {err}");
        Self::Internal("internal error".into())
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        Self::internal(e)
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self::internal(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, m.clone()),
            Self::Unauthorized { .. } => (StatusCode::UNAUTHORIZED, "authentication required".to_string()),
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, (*m).to_string()),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            Self::Conflict(m) => (StatusCode::CONFLICT, m.clone()),
            Self::PayloadTooLarge(m) => (StatusCode::PAYLOAD_TOO_LARGE, m.clone()),
            Self::TooManyRequests { .. } => (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()),
            Self::InsufficientStorage => (
                StatusCode::INSUFFICIENT_STORAGE,
                "server storage limit reached".to_string(),
            ),
            Self::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m.clone()),
        };
        let mut resp = (status, axum::Json(json!({ "error": message }))).into_response();
        match self {
            Self::Unauthorized { challenge: true } => {
                resp.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static(r#"Basic realm="lemmata-relay admin", charset="UTF-8""#),
                );
            }
            Self::TooManyRequests { retry_after } => {
                if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
                    resp.headers_mut().insert(header::RETRY_AFTER, v);
                }
            }
            _ => {}
        }
        resp
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
