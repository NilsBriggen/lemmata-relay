//! Token authentication: admin (`ADMIN_TOKEN`), CI symbol upload (`SYMBOLS_TOKEN`), share owners.

use crate::app::Shared;
use crate::error::ApiError;
use crate::util::secret_eq;
use axum::extract::FromRequestParts;
use axum::http::{header, request::Parts, HeaderMap, Method};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// Header required on state-changing admin requests that authenticate via the browser's cached
/// HTTP Basic credentials. A cross-site form or fetch cannot set it without a CORS preflight,
/// which this server never approves, so it closes the CSRF hole that Basic auth would open.
pub const ADMIN_CSRF_HEADER: &str = "x-relay-admin";

#[derive(Debug, PartialEq, Eq)]
pub enum Credential {
    Bearer(String),
    /// Password part of `Authorization: Basic base64(user:password)`; the username is ignored.
    Basic(String),
}

impl Credential {
    pub fn secret(&self) -> &str {
        match self {
            Credential::Bearer(s) | Credential::Basic(s) => s,
        }
    }
}

pub fn credential(headers: &HeaderMap) -> Option<Credential> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, rest) = value.split_once(' ')?;
    let rest = rest.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return (!rest.is_empty()).then(|| Credential::Bearer(rest.to_string()));
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = String::from_utf8(STANDARD.decode(rest).ok()?).ok()?;
        let (_, password) = decoded.split_once(':')?;
        return (!password.is_empty()).then(|| Credential::Basic(password.to_string()));
    }
    None
}

/// The bearer token only (share owner tokens never travel as Basic credentials).
pub fn bearer(headers: &HeaderMap) -> Option<String> {
    match credential(headers)? {
        Credential::Bearer(t) => Some(t),
        Credential::Basic(_) => None,
    }
}

/// Proof that the request carried a valid `ADMIN_TOKEN`.
pub struct AdminAuth;

impl FromRequestParts<Shared> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &Shared) -> Result<Self, ApiError> {
        let expected = state
            .cfg
            .admin_token
            .as_deref()
            .ok_or(ApiError::Unauthorized { challenge: true })?;
        let cred = credential(&parts.headers).ok_or(ApiError::Unauthorized { challenge: true })?;
        if !secret_eq(cred.secret(), expected) {
            return Err(ApiError::Unauthorized { challenge: true });
        }
        let safe_method = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        if matches!(cred, Credential::Basic(_)) && !safe_method && !parts.headers.contains_key(ADMIN_CSRF_HEADER) {
            return Err(ApiError::Forbidden("missing X-Relay-Admin header"));
        }
        Ok(AdminAuth)
    }
}

/// Symbol upload: CI uses `SYMBOLS_TOKEN`; the admin token is accepted as well.
pub struct SymbolsAuth;

impl FromRequestParts<Shared> for SymbolsAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &Shared) -> Result<Self, ApiError> {
        let Some(token) = bearer(&parts.headers) else {
            return Err(ApiError::Unauthorized { challenge: false });
        };
        let matches = |expected: &Option<String>| expected.as_deref().is_some_and(|e| secret_eq(&token, e));
        if matches(&state.cfg.symbols_token) || matches(&state.cfg.admin_token) {
            Ok(SymbolsAuth)
        } else {
            Err(ApiError::Unauthorized { challenge: false })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(v).unwrap());
        h
    }

    #[test]
    fn parses_bearer_and_basic() {
        assert_eq!(
            credential(&headers("Bearer abc")),
            Some(Credential::Bearer("abc".into()))
        );
        assert_eq!(
            credential(&headers("bearer abc")),
            Some(Credential::Bearer("abc".into()))
        );
        let basic = format!("Basic {}", STANDARD.encode("admin:secret"));
        assert_eq!(credential(&headers(&basic)), Some(Credential::Basic("secret".into())));
        // passwords may contain colons
        let basic = format!("Basic {}", STANDARD.encode("u:a:b"));
        assert_eq!(credential(&headers(&basic)), Some(Credential::Basic("a:b".into())));
    }

    #[test]
    fn rejects_malformed_credentials() {
        assert_eq!(credential(&HeaderMap::new()), None);
        assert_eq!(credential(&headers("Bearer ")), None);
        assert_eq!(credential(&headers("Basic !!!")), None);
        assert_eq!(credential(&headers("Basic dXNlcg==")), None, "no colon");
        assert_eq!(credential(&headers("Digest abc")), None);
    }

    #[test]
    fn bearer_ignores_basic() {
        let basic = format!("Basic {}", STANDARD.encode("u:p"));
        assert_eq!(bearer(&headers(&basic)), None);
        assert_eq!(bearer(&headers("Bearer t")), Some("t".into()));
    }
}
