//! Embedded static UI: share viewer, admin dashboard, privacy page. Everything is compiled into
//! the binary, including PDF.js, so the viewer makes no third-party requests at all.

use crate::app::Shared;
use crate::auth::AdminAuth;
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;

const SHARE_HTML: &str = include_str!("../assets/share.html");
const ADMIN_HTML: &str = include_str!("../assets/admin.html");
const PRIVACY_HTML: &str = include_str!("../assets/privacy.html");
const STYLE_CSS: &str = include_str!("../assets/style.css");
const SHARE_JS: &str = include_str!("../assets/share.js");
const ADMIN_JS: &str = include_str!("../assets/admin.js");
const INK_JS: &str = include_str!("../assets/ink.js");
const PRESENT_JS: &str = include_str!("../assets/present.js");
const EXPORT_JS: &str = include_str!("../assets/export.js");
const PDF_LIB_JS: &[u8] = include_bytes!("../assets/vendor/pdf-lib.min.js");
const PDF_JS: &[u8] = include_bytes!("../assets/vendor/pdf.min.mjs");
const PDF_WORKER_JS: &[u8] = include_bytes!("../assets/vendor/pdf.worker.min.mjs");
const ROBOTS: &str = "User-agent: *\nDisallow: /s/\nDisallow: /admin\nDisallow: /api/\n";

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/", get(|| async { Redirect::to("/privacy") }))
        .route("/privacy", get(privacy))
        .route("/s/{id}", get(|| async { html(SHARE_HTML.to_string()) }))
        .route("/admin", get(admin_page))
        .route("/admin/", get(admin_page))
        .route("/admin/app.js", get(admin_js))
        .route(
            "/static/style.css",
            get(|| async { asset("text/css; charset=utf-8", STYLE_CSS.as_bytes()) }),
        )
        .route(
            "/static/share.js",
            get(|| async { asset("text/javascript; charset=utf-8", SHARE_JS.as_bytes()) }),
        )
        .route(
            "/static/ink.js",
            get(|| async { asset("text/javascript; charset=utf-8", INK_JS.as_bytes()) }),
        )
        .route(
            "/static/present.js",
            get(|| async { asset("text/javascript; charset=utf-8", PRESENT_JS.as_bytes()) }),
        )
        .route(
            "/static/export.js",
            get(|| async { asset("text/javascript; charset=utf-8", EXPORT_JS.as_bytes()) }),
        )
        .route(
            "/static/pdf-lib.min.js",
            get(|| async { asset("text/javascript; charset=utf-8", PDF_LIB_JS) }),
        )
        .route(
            "/static/pdf.min.mjs",
            get(|| async { asset("text/javascript; charset=utf-8", PDF_JS) }),
        )
        .route(
            "/static/pdf.worker.min.mjs",
            get(|| async { asset("text/javascript; charset=utf-8", PDF_WORKER_JS) }),
        )
        .route(
            "/robots.txt",
            get(|| async { asset("text/plain; charset=utf-8", ROBOTS.as_bytes()) }),
        )
}

fn html(body: String) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

fn asset(content_type: &'static str, body: &'static [u8]) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    resp
}

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Contact line for the privacy page, from `PRIVACY_CONTACT` when the operator set it.
fn contact_html(contact: &str) -> String {
    if contact.is_empty() {
        return "using the contact details published on the Lemmata website".to_string();
    }
    let c = escape_html(contact);
    if contact.contains('@') && !contact.contains(char::is_whitespace) {
        format!("by e-mail to <a href=\"mailto:{c}\">{c}</a>")
    } else {
        c
    }
}

async fn privacy(State(state): State<Shared>) -> Response {
    html(PRIVACY_HTML.replace("{{CONTACT}}", &contact_html(&state.cfg.privacy_contact)))
}

async fn admin_page(_auth: AdminAuth) -> Response {
    html(ADMIN_HTML.to_string())
}

async fn admin_js(_auth: AdminAuth) -> Response {
    let mut resp = asset("text/javascript; charset=utf-8", ADMIN_JS.as_bytes());
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_is_escaped_and_linked_only_for_emails() {
        assert!(contact_html("").contains("Lemmata website"));
        assert_eq!(
            contact_html("me@example.org"),
            "by e-mail to <a href=\"mailto:me@example.org\">me@example.org</a>"
        );
        assert_eq!(contact_html("<script>"), "&lt;script&gt;");
        // anything hostile that looks like an address is still escaped in text and attribute
        let evil = contact_html("a@b.c\"><x>");
        assert!(!evil.contains("<x>") && !evil.contains("\"><"), "{evil}");
    }

    #[test]
    fn viewer_never_references_third_parties() {
        for page in [SHARE_HTML, ADMIN_HTML, PRIVACY_HTML] {
            assert!(
                !page.contains("http://") || page.contains("www.w3.org"),
                "external reference"
            );
            assert!(!page.contains("cdn."), "CDN reference");
        }
        assert!(!SHARE_JS.contains("https://cdn"));
    }

    #[test]
    fn presenter_and_export_never_talk_to_the_network() {
        // Ink and the annotated PDF stay in the tab: none of the presenter code may issue a request.
        for (name, src) in [("ink.js", INK_JS), ("present.js", PRESENT_JS), ("export.js", EXPORT_JS)] {
            for banned in [
                "fetch(",
                "XMLHttpRequest",
                "sendBeacon",
                "WebSocket",
                "EventSource",
                "http://",
                "https://",
            ] {
                assert!(!src.contains(banned), "{name} contains {banned}");
            }
        }
        // the only network-touching script is the pdf-lib loader, from our own origin
        assert!(EXPORT_JS.contains("/static/pdf-lib.min.js"));
    }

    #[test]
    fn viewer_html_has_no_inline_styles_or_scripts() {
        // style-src / script-src are 'self': inline attributes and blocks would be blocked by the CSP
        assert!(!SHARE_HTML.contains(" style="), "inline style attribute");
        assert!(!SHARE_HTML.contains("<style"), "inline <style>");
        assert!(!SHARE_HTML.contains("onclick="), "inline handler");
        assert!(!SHARE_HTML.contains("<script>"), "inline script");
    }

    #[test]
    fn vendored_pdf_lib_needs_no_eval() {
        // the CSP has no 'unsafe-eval'
        let src = std::str::from_utf8(PDF_LIB_JS).unwrap();
        assert!(!src.contains("eval(") && !src.contains("new Function"));
    }
}
