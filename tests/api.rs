//! End-to-end tests against the real router (no network socket), a real SQLite file and a real
//! data directory in a temp dir.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use lemmata_relay::config::Limit;
use lemmata_relay::{build_app, janitor, AppState, Config};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const ADMIN: &str = "admin-token-for-tests";
const SYMBOLS: &str = "symbols-token-for-tests";
const FIXTURE: &[u8] = include_bytes!("fixtures/sample.so");
const DAY: i64 = 86_400;

struct T {
    app: Router,
    state: Arc<AppState>,
    dir: tempfile::TempDir,
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&self.body)))
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

impl T {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_tests(dir.path().to_path_buf());
        tweak(&mut cfg);
        let state = AppState::new(cfg).unwrap();
        Self {
            app: build_app(state.clone()),
            state,
            dir,
        }
    }

    async fn send(&self, req: Request<Body>) -> Resp {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap().to_vec();
        Resp {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    async fn get(&self, uri: &str) -> Resp {
        self.send(req(Method::GET, uri, &[], Body::empty())).await
    }

    async fn get_auth(&self, uri: &str, auth: &str) -> Resp {
        self.send(req(Method::GET, uri, &[("authorization", auth)], Body::empty()))
            .await
    }

    async fn admin(&self, method: Method, uri: &str, body: Option<Value>) -> Resp {
        let bearer = format!("Bearer {ADMIN}");
        let mut headers = vec![("authorization", bearer.as_str())];
        let payload = match body {
            Some(v) => {
                headers.push(("content-type", "application/json"));
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        self.send(req(method, uri, &headers, payload)).await
    }

    async fn post_json(&self, uri: &str, body: Value) -> Resp {
        self.send(req(
            Method::POST,
            uri,
            &[("content-type", "application/json")],
            Body::from(body.to_string()),
        ))
        .await
    }

    async fn post_json_from(&self, uri: &str, ip: &str, body: Value) -> Resp {
        self.send(req(
            Method::POST,
            uri,
            &[("content-type", "application/json"), ("x-forwarded-for", ip)],
            Body::from(body.to_string()),
        ))
        .await
    }

    async fn upload_symbols(&self, query: &str, token: Option<&str>, data: Vec<u8>) -> Resp {
        let bearer = token.map(|t| format!("Bearer {t}"));
        let mut headers = vec![];
        if let Some(b) = bearer.as_deref() {
            headers.push(("authorization", b));
        }
        self.send(req(
            Method::POST,
            &format!("/api/v1/admin/symbols?{query}"),
            &headers,
            Body::from(data),
        ))
        .await
    }

    /// Create a share with random "ciphertext" of `size` bytes.
    async fn create_share(&self, size: usize, extra: &[(&str, &str)]) -> (Resp, Vec<u8>) {
        let blob: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let nonce = URL_SAFE_NO_PAD.encode([7u8; 12]);
        let mut headers = vec![
            ("x-nonce", nonce.as_str()),
            ("content-type", "application/octet-stream"),
        ];
        headers.extend_from_slice(extra);
        let resp = self
            .send(req(Method::POST, "/api/v1/shares", &headers, Body::from(blob.clone())))
            .await;
        (resp, blob)
    }

    async fn refresh_share(&self, id: &str, token: &str, blob: Vec<u8>, extra: &[(&str, &str)]) -> Resp {
        let nonce = URL_SAFE_NO_PAD.encode([9u8; 12]);
        let bearer = format!("Bearer {token}");
        let mut headers = vec![("x-nonce", nonce.as_str()), ("authorization", bearer.as_str())];
        headers.extend_from_slice(extra);
        self.send(req(
            Method::PUT,
            &format!("/api/v1/shares/{id}"),
            &headers,
            Body::from(blob),
        ))
        .await
    }

    fn blob_exists(&self, id: &str) -> bool {
        self.dir.path().join("blobs").join(format!("{id}.enc")).exists()
    }

    fn count(&self, table: &str) -> i64 {
        self.state
            .db
            .with(|c| c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)))
            .unwrap()
    }
}

fn req(method: Method, uri: &str, headers: &[(&str, &str)], body: Body) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(body).unwrap()
}

fn crash_json(msg: &str, location: &str) -> Value {
    json!({
        "version": "4.6.0", "os": "windows", "arch": "x86_64", "target": "x86_64-pc-windows-msvc",
        "panic_location": location, "message": msg,
        "backtrace": "   0: 0x1110\n   1: lemmata::main\n             at src/main.rs:10:5\n",
        "app_log_tail": "started\n",
    })
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

// ------------------------------------------------------------------------------------------
// health, ui, headers
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn health_reports_status_uptime_disk_and_janitor() {
    let t = T::new();
    let r = t.get("/api/v1/health").await;
    assert_eq!(r.status, StatusCode::OK);
    let j = r.json();
    assert_eq!(j["status"], "ok");
    assert!(j["uptime_seconds"].is_u64());
    assert_eq!(j["disk"]["cap_bytes"], 5u64 * 1024 * 1024 * 1024);
    assert!(j["disk"]["used_bytes"].is_u64());
    assert!(j["janitor"]["interval_secs"].is_u64());
    assert!(j["janitor"]["last_run_at"].is_null(), "not run yet");

    janitor::run_and_record(&t.state, 1_800_000_000).unwrap();
    let j = t.get("/api/v1/health").await.json();
    assert_eq!(j["janitor"]["last_run_at"], 1_800_000_000i64);
    assert_eq!(j["janitor"]["last_ok"], true);
    assert_eq!(j["janitor"]["last_report"]["expired_shares"], 0);
}

#[tokio::test]
async fn health_turns_degraded_when_the_disk_is_nearly_full() {
    let t = T::with(|c| c.disk_cap_bytes = 1); // the database file alone exceeds this
    let j = t.get("/api/v1/health").await.json();
    assert_eq!(j["status"], "degraded");
}

#[tokio::test]
async fn privacy_page_is_public_and_mentions_both_regimes() {
    let t = T::new();
    let r = t.get("/privacy").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    let html = r.text();
    assert!(html.contains("FADP") && html.contains("GDPR"));
    assert!(html.contains("90 days"));
    assert!(
        html.contains("privacy@example.test"),
        "contact from PRIVACY_CONTACT is rendered"
    );
    assert!(!html.contains("{{CONTACT}}"));
    let root = t.get("/").await;
    assert_eq!(root.status, StatusCode::SEE_OTHER);
    assert_eq!(root.headers[header::LOCATION], "/privacy");
}

#[tokio::test]
async fn pages_carry_a_strict_csp_and_privacy_headers() {
    let t = T::new();
    for uri in ["/privacy", "/s/anything", "/api/v1/health"] {
        let r = t.get(uri).await;
        assert_eq!(r.headers["x-content-type-options"], "nosniff", "{uri}");
        assert_eq!(r.headers["referrer-policy"], "no-referrer", "{uri}");
        assert_eq!(r.headers["x-frame-options"], "DENY", "{uri}");
    }
    let csp = t.get("/s/anything").await.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("'unsafe-inline'") && !csp.contains("'unsafe-eval'") && !csp.contains("http"));
    assert!(!csp.contains("*"), "no wildcard sources");
    assert!(t
        .get("/api/v1/health")
        .await
        .headers
        .get(header::CONTENT_SECURITY_POLICY)
        .is_none());
}

#[tokio::test]
async fn share_viewer_and_static_assets_are_embedded() {
    let t = T::new();
    let page = t.get("/s/abcDEF123").await;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("/static/share.js"));
    // the viewer page is identical for every id: no existence oracle
    assert_eq!(t.get("/s/other").await.body, page.body);

    let js = t.get("/static/share.js").await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js.headers[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .contains("javascript"));
    let js = js.text();
    assert!(js.contains("AES-GCM") && js.contains("PBKDF2") && js.contains("HKDF") && js.contains("location.hash"));
    // PDF.js is bundled, nothing is fetched from a third party
    let pdfjs = t.get("/static/pdf.min.mjs").await;
    assert_eq!(pdfjs.status, StatusCode::OK);
    assert!(pdfjs.body.len() > 100_000);
    assert!(pdfjs.headers[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .contains("javascript"));
    assert_eq!(t.get("/static/pdf.worker.min.mjs").await.status, StatusCode::OK);
    assert_eq!(t.get("/static/style.css").await.status, StatusCode::OK);
    assert_eq!(t.get("/static/nope.js").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get("/robots.txt").await.status, StatusCode::OK);
}

#[tokio::test]
async fn presenter_assets_are_embedded_and_served_as_scripts() {
    let t = T::new();
    let html = t.get("/s/abcDEF123").await.text();
    for id in ["present-btn", "export-btn", "ptoolbar", "ink"] {
        assert!(html.contains(&format!("id=\"{id}\"")), "viewer is missing #{id}");
    }
    assert!(html.contains("Export PDF with drawings"));
    for path in [
        "/static/ink.js",
        "/static/present.js",
        "/static/export.js",
        "/static/pdf-lib.min.js",
    ] {
        let r = t.get(path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert!(
            r.headers[header::CONTENT_TYPE].to_str().unwrap().contains("javascript"),
            "{path}"
        );
        assert!(!r.body.is_empty(), "{path}");
    }
    // pdf-lib is the vendored library, not a stub
    assert!(t.get("/static/pdf-lib.min.js").await.body.len() > 200_000);
}

#[tokio::test]
async fn unknown_routes_are_json_404s() {
    let t = T::new();
    let r = t.get("/nope").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json()["error"], "not found");
}

// ------------------------------------------------------------------------------------------
// admin auth
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn admin_requires_the_admin_token() {
    let t = T::new();
    let r = t.get("/admin").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers[header::WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
        .starts_with("Basic"));

    assert_eq!(
        t.get_auth("/admin", "Bearer wrong-token-wrong-token").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.get_auth("/admin", &format!("Bearer {SYMBOLS}")).await.status,
        StatusCode::UNAUTHORIZED
    );

    let ok = t.get_auth("/admin", &format!("Bearer {ADMIN}")).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert!(ok.text().contains("lemmata-relay"));
    assert!(ok.headers.contains_key(header::CONTENT_SECURITY_POLICY));

    let basic = format!("Basic {}", STANDARD.encode(format!("anyone:{ADMIN}")));
    assert_eq!(t.get_auth("/admin", &basic).await.status, StatusCode::OK);
    assert_eq!(t.get_auth("/admin/", &basic).await.status, StatusCode::OK);
    let bad = format!("Basic {}", STANDARD.encode("anyone:not-the-token-at-all"));
    assert_eq!(t.get_auth("/admin", &bad).await.status, StatusCode::UNAUTHORIZED);

    // the dashboard script is behind the same wall
    assert_eq!(t.get("/admin/app.js").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(t.get_auth("/admin/app.js", &basic).await.status, StatusCode::OK);
}

#[tokio::test]
async fn admin_is_closed_when_no_admin_token_is_configured() {
    let t = T::with(|c| c.admin_token = None);
    assert_eq!(t.get("/admin").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(t.get_auth("/admin", "Bearer ").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        t.get_auth("/admin/api/crashes", "Bearer anything-anything-anything")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn admin_api_is_authenticated_on_both_mount_points() {
    let t = T::new();
    for prefix in ["/admin/api", "/api/v1/admin"] {
        assert_eq!(
            t.get(&format!("{prefix}/crashes")).await.status,
            StatusCode::UNAUTHORIZED,
            "{prefix}"
        );
        assert_eq!(
            t.get(&format!("{prefix}/shares")).await.status,
            StatusCode::UNAUTHORIZED,
            "{prefix}"
        );
        assert_eq!(
            t.get(&format!("{prefix}/symbols")).await.status,
            StatusCode::UNAUTHORIZED,
            "{prefix}"
        );
        let ok = t.admin(Method::GET, &format!("{prefix}/crashes"), None).await;
        assert_eq!(ok.status, StatusCode::OK, "{prefix}");
    }
    // the CI token must not open the admin API
    let r = t.get_auth("/admin/api/crashes", &format!("Bearer {SYMBOLS}")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn basic_auth_mutations_need_the_csrf_header() {
    let t = T::new();
    t.post_json("/api/v1/crashes", crash_json("boom", "src/a.rs:1:1")).await;
    let gid = t.admin(Method::GET, "/admin/api/crashes", None).await.json()["groups"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let basic = format!("Basic {}", STANDARD.encode(format!("u:{ADMIN}")));
    let uri = format!("/admin/api/crashes/{gid}");

    // a cross-site form post carries the browser's cached Basic credentials but cannot add headers
    let r = t
        .send(req(Method::DELETE, &uri, &[("authorization", &basic)], Body::empty()))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(t.count("crash_groups"), 1);

    let r = t
        .send(req(
            Method::DELETE,
            &uri,
            &[("authorization", &basic), ("x-relay-admin", "1")],
            Body::empty(),
        ))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(t.count("crash_groups"), 0);
}

// ------------------------------------------------------------------------------------------
// crash relay
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn crash_ingest_stores_and_returns_an_id() {
    let t = T::new();
    let r = t
        .post_json(
            "/api/v1/crashes",
            crash_json("index out of bounds", "src/render.rs:41:9"),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let j = r.json();
    let id = j["crash_id"].as_str().unwrap();
    assert_eq!(id.len(), 24);
    assert_eq!(j["symbolicated"], false);
    assert_eq!(t.count("crashes"), 1);
    assert_eq!(t.count("crash_groups"), 1);
}

#[tokio::test]
async fn crash_ingest_validates_input() {
    let t = T::new();
    let mut bad = crash_json("x", "y");
    bad["version"] = json!("../../etc");
    assert_eq!(
        t.post_json("/api/v1/crashes", bad).await.status,
        StatusCode::BAD_REQUEST
    );
    let mut bad = crash_json("x", "y");
    bad["target"] = json!("a/b");
    assert_eq!(
        t.post_json("/api/v1/crashes", bad).await.status,
        StatusCode::BAD_REQUEST
    );
    let mut bad = crash_json("x", "y");
    bad["os"] = json!("");
    assert_eq!(
        t.post_json("/api/v1/crashes", bad).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        t.post_json("/api/v1/crashes", json!({ "version": "1" })).await.status,
        StatusCode::BAD_REQUEST
    );
    let r = t
        .send(req(Method::POST, "/api/v1/crashes", &[], Body::from("not json")))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.count("crashes"), 0);
}

#[tokio::test]
async fn crash_ingest_caps_the_body_at_256_kb() {
    let t = T::new();
    let mut big = crash_json("x", "y");
    big["app_log_tail"] = json!("a".repeat(256 * 1024));
    let r = t.post_json("/api/v1/crashes", big).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);

    let mut ok = crash_json("x", "y");
    ok["app_log_tail"] = json!("a".repeat(200 * 1024));
    assert_eq!(t.post_json("/api/v1/crashes", ok).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn crashes_with_the_same_cause_are_grouped() {
    let t = T::new();
    let a = t
        .post_json(
            "/api/v1/crashes",
            crash_json(
                "index out of bounds: the len is 3 but the index is 7",
                "src/render.rs:41:9",
            ),
        )
        .await;
    let b = t
        .post_json(
            "/api/v1/crashes",
            crash_json(
                "index out of bounds: the len is 9 but the index is 12",
                "src/render.rs:41:13",
            ),
        )
        .await;
    let c = t
        .post_json(
            "/api/v1/crashes",
            crash_json("called `Option::unwrap()` on a `None` value", "src/render.rs:41:9"),
        )
        .await;
    let (a, b, c) = (a.json(), b.json(), c.json());
    assert_eq!(a["group_id"], b["group_id"]);
    assert_ne!(a["group_id"], c["group_id"]);
    assert_eq!(t.count("crash_groups"), 2);

    let groups = t.admin(Method::GET, "/admin/api/crashes", None).await.json();
    assert_eq!(groups["total"], 2);
    let counts: Vec<i64> = groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["count"].as_i64().unwrap())
        .collect();
    assert!(counts.contains(&2) && counts.contains(&1));
}

#[tokio::test]
async fn group_keeps_a_bounded_number_of_reports_but_counts_all() {
    let t = T::new();
    for _ in 0..55 {
        t.post_json("/api/v1/crashes", crash_json("same bug", "src/a.rs:1:1"))
            .await;
    }
    assert_eq!(t.count("crashes"), 50);
    let groups = t.admin(Method::GET, "/admin/api/crashes", None).await.json();
    assert_eq!(groups["groups"][0]["count"], 55);
}

#[tokio::test]
async fn home_directories_are_scrubbed_server_side() {
    let t = T::new();
    let mut c = crash_json(
        "failed to open /home/alice/thesis/main.tex",
        "/home/alice/.cargo/src/x.rs:1:1",
    );
    c["backtrace"] = json!("   0: foo\n             at C:\\Users\\Bob\\src\\lib.rs:3\n");
    c["app_log_tail"] = json!("opened /Users/carol/Documents/x.tex\n");
    assert_eq!(t.post_json("/api/v1/crashes", c).await.status, StatusCode::CREATED);
    let dump: String = t
        .state
        .db
        .with(|c| {
            c.query_row(
                "SELECT message || panic_location || backtrace || app_log_tail FROM crashes",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    for name in ["alice", "Bob", "carol"] {
        assert!(!dump.contains(name), "{name} leaked: {dump}");
    }
    assert!(dump.contains("~/thesis/main.tex"));
}

#[tokio::test]
async fn crash_submissions_are_rate_limited_per_ip() {
    let t = T::with(|c| c.rate.crash = Limit { burst: 2, per_hour: 0 });
    let post = |ip: &'static str| t.post_json_from("/api/v1/crashes", ip, crash_json("boom", "src/a.rs:1:1"));
    assert_eq!(post("10.0.0.1").await.status, StatusCode::CREATED);
    assert_eq!(post("10.0.0.1").await.status, StatusCode::CREATED);
    let limited = post("10.0.0.1").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers.contains_key(header::RETRY_AFTER));
    // another client is unaffected
    assert_eq!(post("10.0.0.2").await.status, StatusCode::CREATED);
    assert_eq!(t.count("crashes"), 3);
}

#[tokio::test]
async fn rate_limit_uses_the_rightmost_forwarded_address_behind_a_proxy() {
    let t = T::with(|c| c.rate.crash = Limit { burst: 1, per_hour: 0 });
    // the proxy appended 2.2.2.2; everything left of it is client-controlled and must not matter
    let a = t
        .post_json_from("/api/v1/crashes", "1.1.1.1, 2.2.2.2", crash_json("a", "a.rs:1"))
        .await;
    let b = t
        .post_json_from("/api/v1/crashes", "9.9.9.9, 2.2.2.2", crash_json("b", "b.rs:1"))
        .await;
    assert_eq!(a.status, StatusCode::CREATED);
    assert_eq!(b.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn forwarded_headers_are_ignored_without_trust_proxy() {
    let t = T::with(|c| {
        c.trust_proxy = false;
        c.rate.crash = Limit { burst: 1, per_hour: 0 };
    });
    let a = t
        .post_json_from("/api/v1/crashes", "1.1.1.1", crash_json("a", "a.rs:1"))
        .await;
    let b = t
        .post_json_from("/api/v1/crashes", "3.3.3.3", crash_json("b", "b.rs:1"))
        .await;
    assert_eq!(a.status, StatusCode::CREATED);
    assert_eq!(
        b.status,
        StatusCode::TOO_MANY_REQUESTS,
        "spoofed header must not buy a fresh bucket"
    );
}

// ------------------------------------------------------------------------------------------
// symbols + symbolication
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn symbol_upload_requires_the_symbols_token() {
    let t = T::new();
    let q = "version=4.6.0&target=x86_64-unknown-linux-gnu";
    assert_eq!(
        t.upload_symbols(q, None, FIXTURE.to_vec()).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.upload_symbols(q, Some("wrong-wrong-wrong-wrong"), FIXTURE.to_vec())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(t.count("symbols"), 0);
    let ok = t.upload_symbols(q, Some(SYMBOLS), FIXTURE.to_vec()).await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text());
    let j = ok.json();
    assert_eq!(j["name"], "main");
    assert!(!j["debug_id"].as_str().unwrap().is_empty());
    assert_eq!(t.count("symbols"), 1);
    let dir = t.dir.path().join("symbols/4.6.0/x86_64-unknown-linux-gnu");
    assert!(dir.join("main.symcache").exists());
    let stored: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        stored,
        ["main.symcache"],
        "only the index is kept, never the raw debug file"
    );
}

#[tokio::test]
async fn symbol_upload_validates_names_and_content() {
    let t = T::new();
    let tr = &t;
    let up = |q: &str, data: Vec<u8>| {
        let q = q.to_string();
        async move { tr.upload_symbols(&q, Some(SYMBOLS), data).await }
    };
    assert_eq!(
        up("version=..&target=x", FIXTURE.to_vec()).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        up("version=1&target=a%2Fb", FIXTURE.to_vec()).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        up("version=1&target=x&name=..%2Fevil", FIXTURE.to_vec()).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(up("version=1&target=x", vec![]).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(up("version=1", FIXTURE.to_vec()).await.status, StatusCode::BAD_REQUEST);
    let junk = up("version=1&target=x", b"this is not a debug file at all".to_vec()).await;
    assert_eq!(junk.status, StatusCode::BAD_REQUEST);
    assert!(junk.json()["error"].as_str().unwrap().contains("debug"));
    assert_eq!(t.count("symbols"), 0);
    assert!(!t.dir.path().join("symbols/..").join("evil.symcache").exists());
    assert!(
        !t.dir.path().join("symbols/1").exists(),
        "a rejected upload leaves no directory behind"
    );
}

#[tokio::test]
async fn gzip_compressed_symbol_archives_are_accepted() {
    let t = T::new();
    let r = t
        .upload_symbols(
            "version=1.0.0&target=x&name=lemmata.debug",
            Some(SYMBOLS),
            gzip(FIXTURE),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json()["size"], FIXTURE.len());
}

#[tokio::test]
async fn crashes_are_symbolicated_on_ingest_when_symbols_exist() {
    let t = T::new();
    let q = "version=4.6.0&target=x86_64-pc-windows-msvc";
    assert_eq!(
        t.upload_symbols(q, Some(SYMBOLS), FIXTURE.to_vec()).await.status,
        StatusCode::CREATED
    );

    let mut c = crash_json("boom", "src/a.rs:1:1");
    c["backtrace"] = json!("stack backtrace:\n   0: 0x1110\n   1: 0x1125\n   2: lemmata::main\n             at src/main.rs:10:5\n   3: 0xdeadbeef00\n");
    let r = t.post_json("/api/v1/crashes", c).await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.json()["symbolicated"], true);

    let gid = r.json()["group_id"].as_str().unwrap().to_string();
    let d = t
        .admin(Method::GET, &format!("/admin/api/crashes/{gid}"), None)
        .await
        .json();
    let report = &d["reports"][0];
    assert_eq!(report["symbolicated"], true);
    let sym = report["symbolicated_backtrace"].as_str().unwrap();
    assert!(sym.contains("relay_inner_fn"), "{sym}");
    assert!(sym.contains("relay_outer_fn"), "{sym}");
    assert!(sym.contains("sample.c"), "{sym}");
    assert!(sym.contains("lemmata::main"), "already-named frames stay: {sym}");
    assert!(sym.contains("0xdeadbeef00"), "unresolvable frames stay raw: {sym}");
    assert!(
        report["backtrace"].as_str().unwrap().contains("0x1110"),
        "raw trace is kept as well"
    );
}

#[tokio::test]
async fn image_base_is_subtracted_before_lookup() {
    let t = T::new();
    t.upload_symbols(
        "version=4.6.0&target=x86_64-pc-windows-msvc",
        Some(SYMBOLS),
        FIXTURE.to_vec(),
    )
    .await;
    let mut c = crash_json("boom", "src/a.rs:1:1");
    c["backtrace"] = json!("   0: 0x7ff600001110\n");
    c["image_base"] = json!("0x7ff600000000");
    assert_eq!(t.post_json("/api/v1/crashes", c).await.json()["symbolicated"], true);
}

#[tokio::test]
async fn symbols_for_other_releases_are_not_used() {
    let t = T::new();
    t.upload_symbols(
        "version=4.5.0&target=x86_64-pc-windows-msvc",
        Some(SYMBOLS),
        FIXTURE.to_vec(),
    )
    .await;
    let r = t.post_json("/api/v1/crashes", crash_json("boom", "src/a.rs:1:1")).await;
    assert_eq!(r.json()["symbolicated"], false);
}

#[tokio::test]
async fn late_symbol_upload_symbolicates_stored_crashes() {
    let t = T::new();
    let r = t.post_json("/api/v1/crashes", crash_json("boom", "src/a.rs:1:1")).await;
    assert_eq!(r.json()["symbolicated"], false);
    let gid = r.json()["group_id"].as_str().unwrap().to_string();

    let up = t
        .upload_symbols(
            "version=4.6.0&target=x86_64-pc-windows-msvc",
            Some(SYMBOLS),
            FIXTURE.to_vec(),
        )
        .await;
    assert_eq!(up.json()["symbolicated_reports"], 1);

    let d = t
        .admin(Method::GET, &format!("/admin/api/crashes/{gid}"), None)
        .await
        .json();
    assert_eq!(d["reports"][0]["symbolicated"], true);
    assert!(d["reports"][0]["symbolicated_backtrace"]
        .as_str()
        .unwrap()
        .contains("relay_inner_fn"));
}

#[tokio::test]
async fn symbols_can_be_listed_and_deleted_from_the_dashboard() {
    let t = T::new();
    let q = "version=4.6.0&target=x86_64-unknown-linux-gnu";
    t.upload_symbols(q, Some(SYMBOLS), FIXTURE.to_vec()).await;
    let list = t.admin(Method::GET, "/admin/api/symbols", None).await.json();
    assert_eq!(list["symbols"][0]["version"], "4.6.0");
    assert_eq!(list["symbols"][0]["target"], "x86_64-unknown-linux-gnu");

    let r = t
        .admin(
            Method::DELETE,
            "/admin/api/symbols/4.6.0/x86_64-unknown-linux-gnu",
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(t.count("symbols"), 0);
    assert!(!t.dir.path().join("symbols/4.6.0").exists());
    let again = t
        .admin(
            Method::DELETE,
            "/admin/api/symbols/4.6.0/x86_64-unknown-linux-gnu",
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    let bad = t.admin(Method::DELETE, "/admin/api/symbols/../etc", None).await;
    assert_ne!(bad.status, StatusCode::NO_CONTENT);
}

// ------------------------------------------------------------------------------------------
// admin: crash management
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn crash_groups_can_be_triaged_filtered_and_deleted() {
    let t = T::new();
    let a = t
        .post_json("/api/v1/crashes", crash_json("bug a", "src/a.rs:1:1"))
        .await
        .json();
    let b = t
        .post_json("/api/v1/crashes", crash_json("bug b", "src/b.rs:2:1"))
        .await
        .json();
    let (ga, gb) = (a["group_id"].as_str().unwrap(), b["group_id"].as_str().unwrap());

    let new = t.admin(Method::GET, "/admin/api/crashes?status=new", None).await.json();
    assert_eq!(new["total"], 2);

    let r = t
        .admin(
            Method::PATCH,
            &format!("/admin/api/crashes/{ga}"),
            Some(json!({ "status": "triaged" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = t
        .admin(
            Method::PATCH,
            &format!("/admin/api/crashes/{gb}"),
            Some(json!({ "status": "fixed" })),
        )
        .await;
    assert_eq!(r.json()["status"], "fixed");
    let bad = t
        .admin(
            Method::PATCH,
            &format!("/admin/api/crashes/{ga}"),
            Some(json!({ "status": "wontfix" })),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let missing = t
        .admin(
            Method::PATCH,
            "/admin/api/crashes/nope",
            Some(json!({ "status": "new" })),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    assert_eq!(
        t.admin(Method::GET, "/admin/api/crashes?status=triaged", None)
            .await
            .json()["total"],
        1
    );
    assert_eq!(
        t.admin(Method::GET, "/admin/api/crashes?status=bogus", None)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );

    let detail = t
        .admin(Method::GET, &format!("/admin/api/crashes/{ga}"), None)
        .await
        .json();
    assert_eq!(detail["group"]["status"], "triaged");
    let cid = detail["reports"][0]["id"].as_str().unwrap();
    assert_eq!(
        t.admin(Method::DELETE, &format!("/admin/api/crashes/{ga}/reports/{cid}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(t.count("crashes"), 1);

    assert_eq!(
        t.admin(Method::DELETE, &format!("/admin/api/crashes/{gb}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(t.count("crashes"), 0, "reports go with their group");
    assert_eq!(
        t.admin(Method::DELETE, &format!("/admin/api/crashes/{gb}"), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

// ------------------------------------------------------------------------------------------
// shares
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn share_create_returns_credentials_and_serves_the_blob_back() {
    let t = T::new();
    let (r, blob) = t.create_share(5000, &[("x-ttl-days", "7")]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let j = r.json();
    let id = j["share_id"].as_str().unwrap();
    assert_eq!(j["revision"], 1);
    assert_eq!(j["ttl_days"], 7);
    assert_eq!(id.len(), 22);
    assert_eq!(j["owner_token"].as_str().unwrap().len(), 43, "256-bit token");
    let expires = j["expires_at"].as_i64().unwrap();
    assert!((expires - lemmata_relay::util::now_secs() - 7 * DAY).abs() < 5);

    let b = t.get(&format!("/api/v1/shares/{id}/blob")).await;
    assert_eq!(b.status, StatusCode::OK);
    assert_eq!(b.body, blob);
    assert_eq!(b.headers["x-revision"], "1");
    assert_eq!(b.headers["x-expires-at"].to_str().unwrap(), expires.to_string());
    assert_eq!(b.headers["x-nonce"], URL_SAFE_NO_PAD.encode([7u8; 12]).as_str());
    assert!(!b.headers.contains_key("x-password-salt"));
    assert_eq!(b.headers[header::CONTENT_TYPE], "application/octet-stream");

    let meta = t.get(&format!("/api/v1/shares/{id}")).await.json();
    assert_eq!(meta["revision"], 1);
    assert_eq!(meta["size"], 5000);
    assert_eq!(meta["comment_count"], 0);
    assert!(meta.get("owner_token").is_none() && meta.get("owner_hash").is_none());
}

#[tokio::test]
async fn owner_token_is_stored_only_as_a_hash() {
    let t = T::new();
    let (r, _) = t.create_share(100, &[]).await;
    let token = r.json()["owner_token"].as_str().unwrap().to_string();
    let stored: String = t
        .state
        .db
        .with(|c| c.query_row("SELECT owner_hash FROM shares", [], |r| r.get(0)))
        .unwrap();
    assert_ne!(stored, token);
    assert_eq!(stored, lemmata_relay::util::sha256_hex(token.as_bytes()));
}

#[tokio::test]
async fn share_default_ttl_is_14_days_and_only_known_ttls_are_allowed() {
    let t = T::new();
    let (r, _) = t.create_share(100, &[]).await;
    assert_eq!(r.json()["ttl_days"], 14);
    for ok in ["1", "7", "14", "30"] {
        let (r, _) = t.create_share(100, &[("x-ttl-days", ok)]).await;
        assert_eq!(r.status, StatusCode::CREATED, "ttl {ok}");
    }
    for bad in ["0", "2", "31", "-1", "abc", "365"] {
        let (r, _) = t.create_share(100, &[("x-ttl-days", bad)]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "ttl {bad}");
    }
}

#[tokio::test]
async fn share_create_validates_nonce_salt_and_size() {
    let t = T::new();
    // no nonce
    let r = t
        .send(req(Method::POST, "/api/v1/shares", &[], Body::from(vec![1u8; 100])))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // nonce of the wrong length
    let short = URL_SAFE_NO_PAD.encode([1u8; 8]);
    let r = t
        .send(req(
            Method::POST,
            "/api/v1/shares",
            &[("x-nonce", &short)],
            Body::from(vec![1u8; 100]),
        ))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // too short to hold even an auth tag
    let (r, _) = t.create_share(10, &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // bad salt
    let (r, _) = t.create_share(100, &[("x-password-salt", "!!")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.count("shares"), 0);
}

#[tokio::test]
async fn share_upload_is_capped_at_25_mb() {
    let t = T::new();
    let (r, _) = t.create_share(25 * 1024 * 1024 + 1, &[]).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(t.count("shares"), 0);
    let (r, _) = t.create_share(25 * 1024 * 1024, &[]).await;
    assert_eq!(r.status, StatusCode::CREATED);
}

#[tokio::test]
async fn password_salt_is_stored_and_served() {
    let t = T::new();
    let salt = URL_SAFE_NO_PAD.encode([5u8; 16]);
    let (r, _) = t.create_share(100, &[("x-password-salt", &salt)]).await;
    let id = r.json()["share_id"].as_str().unwrap().to_string();
    let b = t.get(&format!("/api/v1/shares/{id}/blob")).await;
    assert_eq!(b.headers["x-password-salt"].to_str().unwrap(), salt);
    assert_eq!(
        t.get(&format!("/api/v1/shares/{id}")).await.json()["password_salt"],
        salt.as_str()
    );
}

#[tokio::test]
async fn share_refresh_replaces_the_blob_in_place_and_bumps_the_revision() {
    let t = T::new();
    let (r, original) = t.create_share(1000, &[("x-ttl-days", "7")]).await;
    let j = r.json();
    let (id, token) = (
        j["share_id"].as_str().unwrap().to_string(),
        j["owner_token"].as_str().unwrap().to_string(),
    );
    let first_expiry = j["expires_at"].as_i64().unwrap();

    // make the share look old so the expiry reset is observable
    t.state
        .db
        .with(|c| c.execute("UPDATE shares SET expires_at = expires_at - ?1", [3 * DAY]))
        .unwrap();

    let newer: Vec<u8> = (0..2222).map(|i| (i % 199) as u8).collect();
    let r = t.refresh_share(&id, &token, newer.clone(), &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let j = r.json();
    assert_eq!(j["share_id"], id.as_str(), "same link");
    assert_eq!(j["revision"], 2);
    assert!(
        j["expires_at"].as_i64().unwrap() >= first_expiry - 5,
        "ttl timer restarted (7 days kept)"
    );

    let b = t.get(&format!("/api/v1/shares/{id}/blob")).await;
    assert_eq!(b.body, newer);
    assert_ne!(b.body, original);
    assert_eq!(b.headers["x-revision"], "2");
    assert_eq!(
        b.headers["x-nonce"],
        URL_SAFE_NO_PAD.encode([9u8; 12]).as_str(),
        "fresh nonce per revision"
    );

    let r = t
        .refresh_share(&id, &token, newer.clone(), &[("x-ttl-days", "30")])
        .await;
    assert_eq!(r.json()["revision"], 3);
    assert_eq!(r.json()["ttl_days"], 30);
    assert_eq!(t.get(&format!("/api/v1/shares/{id}")).await.json()["revision"], 3);
    assert_eq!(t.count("shares"), 1);
    let blobs = std::fs::read_dir(t.dir.path().join("blobs")).unwrap().count();
    assert_eq!(blobs, 1, "no temp files or old revisions left behind");
}

#[tokio::test]
async fn share_refresh_and_revoke_need_the_owner_token() {
    let t = T::new();
    let (r, blob) = t.create_share(500, &[]).await;
    let j = r.json();
    let (id, token) = (
        j["share_id"].as_str().unwrap().to_string(),
        j["owner_token"].as_str().unwrap().to_string(),
    );
    let uri = format!("/api/v1/shares/{id}");

    // no credentials
    let nonce = URL_SAFE_NO_PAD.encode([9u8; 12]);
    let r = t
        .send(req(
            Method::PUT,
            &uri,
            &[("x-nonce", &nonce)],
            Body::from(vec![0u8; 100]),
        ))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = t.send(req(Method::DELETE, &uri, &[], Body::empty())).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // wrong token
    let r = t.refresh_share(&id, "not-the-owner-token", vec![0u8; 100], &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t
        .send(req(
            Method::DELETE,
            &uri,
            &[("authorization", "Bearer not-the-owner-token")],
            Body::empty(),
        ))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // the admin token is not an owner token
    let r = t
        .send(req(
            Method::DELETE,
            &uri,
            &[("authorization", &format!("Bearer {ADMIN}"))],
            Body::empty(),
        ))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // another share's owner token does not work either
    let (other, _) = t.create_share(100, &[]).await;
    let other_token = other.json()["owner_token"].as_str().unwrap().to_string();
    assert_eq!(
        t.refresh_share(&id, &other_token, vec![0u8; 100], &[]).await.status,
        StatusCode::FORBIDDEN
    );

    // nothing changed
    let b = t.get(&format!("{uri}/blob")).await;
    assert_eq!(b.body, blob);
    assert_eq!(b.headers["x-revision"], "1");
    // the real owner still can
    assert_eq!(
        t.refresh_share(&id, &token, vec![3u8; 100], &[]).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn share_refresh_cannot_change_the_password_salt() {
    let t = T::new();
    let salt = URL_SAFE_NO_PAD.encode([5u8; 16]);
    let (r, _) = t.create_share(100, &[("x-password-salt", &salt)]).await;
    let (id, token) = (
        r.json()["share_id"].as_str().unwrap().to_string(),
        r.json()["owner_token"].as_str().unwrap().to_string(),
    );
    let other = URL_SAFE_NO_PAD.encode([6u8; 16]);
    assert_eq!(
        t.refresh_share(&id, &token, vec![1u8; 100], &[("x-password-salt", &other)])
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        t.refresh_share(&id, &token, vec![1u8; 100], &[("x-password-salt", &salt)])
            .await
            .status,
        StatusCode::OK
    );
    // salt is kept when the header is omitted
    assert_eq!(
        t.refresh_share(&id, &token, vec![1u8; 100], &[]).await.status,
        StatusCode::OK
    );
    let b = t.get(&format!("/api/v1/shares/{id}/blob")).await;
    assert_eq!(b.headers["x-password-salt"].to_str().unwrap(), salt);
}

#[tokio::test]
async fn share_revoke_hard_deletes_blob_comments_and_row() {
    let t = T::new();
    let (r, _) = t.create_share(500, &[]).await;
    let (id, token) = (
        r.json()["share_id"].as_str().unwrap().to_string(),
        r.json()["owner_token"].as_str().unwrap().to_string(),
    );
    let c = post_comment(&t, &id, "c1", 1, b"hello").await;
    assert_eq!(c.status, StatusCode::CREATED);
    assert!(t.blob_exists(&id));
    assert_eq!(t.count("comments"), 1);

    let r = t
        .send(req(
            Method::DELETE,
            &format!("/api/v1/shares/{id}"),
            &[("authorization", &format!("Bearer {token}"))],
            Body::empty(),
        ))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    assert!(!t.blob_exists(&id), "blob file unlinked");
    assert_eq!(t.count("shares"), 0);
    assert_eq!(t.count("comments"), 0, "comments gone with the share");
    assert_eq!(
        t.get(&format!("/api/v1/shares/{id}/blob")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&format!("/api/v1/shares/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&format!("/api/v1/shares/{id}/comments")).await.status,
        StatusCode::NOT_FOUND
    );
    let again = t
        .send(req(
            Method::DELETE,
            &format!("/api/v1/shares/{id}"),
            &[("authorization", &format!("Bearer {token}"))],
            Body::empty(),
        ))
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn unknown_and_malformed_share_ids_are_404() {
    let t = T::new();
    for id in ["nope", "..", "a%2Fb", "%00", &"x".repeat(100)] {
        assert_eq!(
            t.get(&format!("/api/v1/shares/{id}/blob")).await.status,
            StatusCode::NOT_FOUND,
            "{id}"
        );
        assert_eq!(
            t.get(&format!("/api/v1/shares/{id}")).await.status,
            StatusCode::NOT_FOUND,
            "{id}"
        );
    }
}

#[tokio::test]
async fn share_writes_are_rate_limited() {
    let t = T::with(|c| c.rate.share_write = Limit { burst: 2, per_hour: 0 });
    assert_eq!(t.create_share(100, &[]).await.0.status, StatusCode::CREATED);
    assert_eq!(t.create_share(100, &[]).await.0.status, StatusCode::CREATED);
    assert_eq!(t.create_share(100, &[]).await.0.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(t.count("shares"), 2);
    // reading is not limited
    let id: String = t
        .state
        .db
        .with(|c| c.query_row("SELECT id FROM shares LIMIT 1", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(t.get(&format!("/api/v1/shares/{id}/blob")).await.status, StatusCode::OK);
}

#[tokio::test]
async fn disk_cap_rejects_new_shares_with_507() {
    let mut t = T::new();
    t.state_with_cap(10 * 1024 * 1024);
    let used = lemmata_relay::health::usage(&t.state).unwrap().total();
    t.state_with_cap(used + 60_000);
    let (r, _) = t.create_share(30_000, &[]).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let (r, _) = t.create_share(30_000, &[]).await;
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(t.count("shares"), 1);
    assert_eq!(
        std::fs::read_dir(t.dir.path().join("blobs")).unwrap().count(),
        1,
        "rejected upload leaves no file"
    );
}

impl T {
    /// Rebuild the app on the same data dir with a different disk cap.
    fn state_with_cap(&mut self, cap: u64) {
        let mut cfg = self.state.cfg.clone();
        cfg.disk_cap_bytes = cap;
        self.state = AppState::new(cfg).unwrap();
        self.app = build_app(self.state.clone());
    }
}

// ------------------------------------------------------------------------------------------
// comments
// ------------------------------------------------------------------------------------------

async fn post_comment(t: &T, id: &str, comment_id: &str, revision: i64, plaintext: &[u8]) -> Resp {
    // opaque to the server: any bytes of at least tag length will do
    let mut ct = plaintext.to_vec();
    ct.resize(plaintext.len().max(16), 0xAB);
    t.post_json(
        &format!("/api/v1/shares/{id}/comments"),
        json!({
            "comment_id": comment_id, "revision": revision,
            "nonce": URL_SAFE_NO_PAD.encode([1u8; 12]), "ciphertext": URL_SAFE_NO_PAD.encode(ct),
        }),
    )
    .await
}

async fn new_share(t: &T) -> (String, String) {
    let (r, _) = t.create_share(300, &[]).await;
    let j = r.json();
    (
        j["share_id"].as_str().unwrap().to_string(),
        j["owner_token"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn encrypted_comment_round_trip() {
    let t = T::new();
    let (id, _) = new_share(&t).await;

    // The client side: a random key that never leaves it, AES-256-GCM, JSON plaintext.
    let key = [42u8; 32];
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let nonce_bytes = [3u8; 12];
    let plaintext = json!({
        "author": "Reviewer Rita", "page": 3, "x": 0.25, "y": 0.5,
        "quote": "the quick brown fox", "body": "Please clarify this sentence.", "created_at": 1_800_000_000_000i64,
    })
    .to_string();
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_bytes())
        .unwrap();

    let r = t
        .post_json(
            &format!("/api/v1/shares/{id}/comments"),
            json!({
                "comment_id": "rita-1", "revision": 1,
                "nonce": URL_SAFE_NO_PAD.encode(nonce_bytes), "ciphertext": URL_SAFE_NO_PAD.encode(&ct),
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json()["seq"], 1);

    // Lemmata later pulls the ciphertext and decrypts it locally.
    let list = t.get(&format!("/api/v1/shares/{id}/comments")).await.json();
    let c = &list["comments"][0];
    assert_eq!(c["comment_id"], "rita-1");
    assert_eq!(c["revision"], 1);
    let got_ct = URL_SAFE_NO_PAD.decode(c["ciphertext"].as_str().unwrap()).unwrap();
    let got_nonce = URL_SAFE_NO_PAD.decode(c["nonce"].as_str().unwrap()).unwrap();
    assert_eq!(got_ct, ct, "server returns the bytes it was given");
    let decrypted = cipher
        .decrypt(Nonce::from_slice(&got_nonce), got_ct.as_slice())
        .unwrap();
    let back: Value = serde_json::from_slice(&decrypted).unwrap();
    assert_eq!(back["body"], "Please clarify this sentence.");
    assert_eq!(back["page"], 3);

    // And the relay holds no plaintext anywhere: not in the DB, not in the response.
    let raw: String = t
        .state
        .db
        .with(|c| {
            c.query_row("SELECT comment_id || nonce || ciphertext FROM comments", [], |r| {
                r.get(0)
            })
        })
        .unwrap();
    assert!(!raw.contains("clarify") && !raw.contains("Rita"));
    assert!(!list.to_string().contains("clarify"));
    // a wrong key cannot read it
    let wrong = Aes256Gcm::new_from_slice(&[1u8; 32]).unwrap();
    assert!(wrong.decrypt(Nonce::from_slice(&got_nonce), got_ct.as_slice()).is_err());
}

#[tokio::test]
async fn comments_are_listed_in_order_with_a_cursor() {
    let t = T::new();
    let (id, _) = new_share(&t).await;
    for n in 1..=3 {
        assert_eq!(
            post_comment(&t, &id, &format!("c{n}"), 1, format!("body {n}").as_bytes())
                .await
                .status,
            StatusCode::CREATED
        );
    }
    let all = t.get(&format!("/api/v1/shares/{id}/comments")).await.json();
    let ids: Vec<&str> = all["comments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["comment_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["c1", "c2", "c3"]);
    let cursor = all["next_cursor"].as_i64().unwrap();
    assert_eq!(cursor, 3);
    assert_eq!(all["revision"], 1);

    post_comment(&t, &id, "c4", 1, b"body 4").await;
    let newer = t
        .get(&format!("/api/v1/shares/{id}/comments?since={cursor}"))
        .await
        .json();
    assert_eq!(newer["comments"].as_array().unwrap().len(), 1);
    assert_eq!(newer["comments"][0]["comment_id"], "c4");
    let none = t
        .get(&format!("/api/v1/shares/{id}/comments?since={}", newer["next_cursor"]))
        .await
        .json();
    assert_eq!(none["comments"].as_array().unwrap().len(), 0);
    assert_eq!(
        none["next_cursor"], newer["next_cursor"],
        "cursor does not move backwards on empty polls"
    );

    assert_eq!(t.get(&format!("/api/v1/shares/{id}")).await.json()["comment_count"], 4);
}

#[tokio::test]
async fn comment_post_is_idempotent_per_comment_id() {
    let t = T::new();
    let (id, _) = new_share(&t).await;
    let a = post_comment(&t, &id, "same", 1, b"first").await;
    assert_eq!(a.status, StatusCode::CREATED);
    let b = post_comment(&t, &id, "same", 1, b"first").await;
    assert_eq!(b.status, StatusCode::OK);
    assert_eq!(a.json()["seq"], b.json()["seq"]);
    assert_eq!(t.count("comments"), 1);
}

#[tokio::test]
async fn comment_validation() {
    let t = T::new();
    let (id, _) = new_share(&t).await;
    let uri = format!("/api/v1/shares/{id}/comments");
    let good = |ct: Value| json!({ "comment_id": "x", "revision": 1, "nonce": URL_SAFE_NO_PAD.encode([1u8; 12]), "ciphertext": ct });

    // ciphertext shorter than a GCM tag
    assert_eq!(
        t.post_json(&uri, good(json!(URL_SAFE_NO_PAD.encode([1u8; 8]))))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    // not base64
    assert_eq!(
        t.post_json(&uri, good(json!("***"))).await.status,
        StatusCode::BAD_REQUEST
    );
    // over 8 KB
    let big = URL_SAFE_NO_PAD.encode(vec![1u8; 8 * 1024 + 1]);
    assert_eq!(
        t.post_json(&uri, good(json!(big))).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // exactly 8 KB is fine
    let max = URL_SAFE_NO_PAD.encode(vec![1u8; 8 * 1024]);
    assert_eq!(t.post_json(&uri, good(json!(max))).await.status, StatusCode::CREATED);
    // bad nonce, bad id, bad revision
    let ct = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let mut v = good(json!(ct));
    v["nonce"] = json!("AAAA");
    assert_eq!(t.post_json(&uri, v).await.status, StatusCode::BAD_REQUEST);
    let mut v = good(json!(ct));
    v["comment_id"] = json!("a/b");
    assert_eq!(t.post_json(&uri, v).await.status, StatusCode::BAD_REQUEST);
    for rev in [0, 2, -1] {
        let mut v = good(json!(ct));
        v["comment_id"] = json!(format!("r{rev}"));
        v["revision"] = json!(rev);
        assert_eq!(
            t.post_json(&uri, v).await.status,
            StatusCode::BAD_REQUEST,
            "revision {rev}"
        );
    }
    // unknown share
    let r = t.post_json("/api/v1/shares/unknown/comments", good(json!(ct))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(t.count("comments"), 1);
}

#[tokio::test]
async fn comments_may_reference_older_revisions_after_a_refresh() {
    let t = T::new();
    let (id, token) = new_share(&t).await;
    assert_eq!(
        post_comment(&t, &id, "old", 1, b"on rev 1").await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        t.refresh_share(&id, &token, vec![5u8; 300], &[]).await.status,
        StatusCode::OK
    );
    assert_eq!(
        post_comment(&t, &id, "stale", 1, b"still on rev 1").await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        post_comment(&t, &id, "new", 2, b"on rev 2").await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        post_comment(&t, &id, "future", 3, b"not yet").await.status,
        StatusCode::BAD_REQUEST
    );
    let list = t.get(&format!("/api/v1/shares/{id}/comments")).await.json();
    assert_eq!(list["revision"], 2);
    let revs: Vec<i64> = list["comments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["revision"].as_i64().unwrap())
        .collect();
    assert_eq!(revs, [1, 1, 2], "comments survive a refresh");
}

#[tokio::test]
async fn a_share_holds_at_most_500_comments() {
    let t = T::new();
    let (id, _) = new_share(&t).await;
    t.state
        .db
        .with(|c| {
            let tx = c.transaction()?;
            for n in 0..500 {
                tx.execute(
                    "INSERT INTO comments(share_id, comment_id, revision, nonce, ciphertext, created_at)
                     VALUES (?1, ?2, 1, 'n', 'c', 0)",
                    rusqlite::params![id, format!("seed{n}")],
                )?;
            }
            tx.commit()
        })
        .unwrap();
    let r = post_comment(&t, &id, "one-too-many", 1, b"x").await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(t.count("comments"), 500);
    // a retry of an existing comment still answers normally
    assert_eq!(post_comment(&t, &id, "seed3", 1, b"x").await.status, StatusCode::OK);
}

#[tokio::test]
async fn comment_posts_are_rate_limited() {
    let t = T::with(|c| c.rate.comment = Limit { burst: 2, per_hour: 0 });
    let (id, _) = new_share(&t).await;
    assert_eq!(post_comment(&t, &id, "a", 1, b"x").await.status, StatusCode::CREATED);
    assert_eq!(post_comment(&t, &id, "b", 1, b"x").await.status, StatusCode::CREATED);
    assert_eq!(
        post_comment(&t, &id, "c", 1, b"x").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        t.get(&format!("/api/v1/shares/{id}/comments")).await.status,
        StatusCode::OK,
        "reads unaffected"
    );
}

// ------------------------------------------------------------------------------------------
// janitor / TTL
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn expired_shares_read_as_gone_before_the_janitor_even_runs() {
    let t = T::new();
    let (id, token) = new_share(&t).await;
    t.state
        .db
        .with(|c| c.execute("UPDATE shares SET expires_at = 1", []))
        .unwrap();
    assert_eq!(
        t.get(&format!("/api/v1/shares/{id}/blob")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&format!("/api/v1/shares/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        post_comment(&t, &id, "late", 1, b"x").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.refresh_share(&id, &token, vec![1u8; 100], &[]).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn janitor_hard_deletes_expired_shares_blobs_and_comments() {
    let t = T::new();
    let (short, _) = {
        let (r, _) = t.create_share(300, &[("x-ttl-days", "1")]).await;
        (r.json()["share_id"].as_str().unwrap().to_string(), ())
    };
    let (long, _) = {
        let (r, _) = t.create_share(300, &[("x-ttl-days", "30")]).await;
        (r.json()["share_id"].as_str().unwrap().to_string(), ())
    };
    post_comment(&t, &short, "c", 1, b"x").await;
    post_comment(&t, &long, "c", 1, b"x").await;
    let now = lemmata_relay::util::now_secs();

    // before expiry: nothing to do
    let r = janitor::run_once(&t.state, now + DAY - 60).unwrap();
    assert_eq!(r.expired_shares, 0);
    assert!(t.blob_exists(&short));

    // 1-day share is past its TTL, 30-day share is not
    let r = janitor::run_once(&t.state, now + DAY + 60).unwrap();
    assert_eq!(r.expired_shares, 1);
    assert!(!t.blob_exists(&short), "ciphertext file removed from disk");
    assert!(t.blob_exists(&long));
    assert_eq!(t.count("shares"), 1);
    assert_eq!(t.count("comments"), 1, "only the expired share's comments went");

    let r = janitor::run_once(&t.state, now + 31 * DAY).unwrap();
    assert_eq!(r.expired_shares, 1);
    assert_eq!(t.count("shares"), 0);
    assert_eq!(t.count("comments"), 0);
    assert_eq!(std::fs::read_dir(t.dir.path().join("blobs")).unwrap().count(), 0);
}

#[tokio::test]
async fn refreshing_a_share_pushes_the_janitor_deadline_out() {
    let t = T::new();
    let (r, _) = t.create_share(300, &[("x-ttl-days", "1")]).await;
    let (id, token) = (
        r.json()["share_id"].as_str().unwrap().to_string(),
        r.json()["owner_token"].as_str().unwrap().to_string(),
    );
    let now = lemmata_relay::util::now_secs();
    assert_eq!(
        t.refresh_share(&id, &token, vec![1u8; 300], &[("x-ttl-days", "14")])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(janitor::run_once(&t.state, now + 2 * DAY).unwrap().expired_shares, 0);
    assert_eq!(janitor::run_once(&t.state, now + 15 * DAY).unwrap().expired_shares, 1);
}

#[tokio::test]
async fn janitor_deletes_crash_reports_after_90_days() {
    let t = T::new();
    t.post_json("/api/v1/crashes", crash_json("old bug", "src/old.rs:1:1"))
        .await;
    let now = lemmata_relay::util::now_secs();
    let r = janitor::run_once(&t.state, now + 89 * DAY).unwrap();
    assert_eq!((r.old_crashes, r.old_crash_groups), (0, 0));
    assert_eq!(t.count("crashes"), 1);

    // a fresh report for the same bug keeps the group alive, old reports still go
    t.state
        .db
        .with(|c| c.execute("UPDATE crashes SET received_at = received_at - ?1", [100 * DAY]))
        .unwrap();
    t.post_json("/api/v1/crashes", crash_json("old bug", "src/old.rs:1:1"))
        .await;
    let r = janitor::run_once(&t.state, now).unwrap();
    assert_eq!(r.old_crashes, 1);
    assert_eq!(r.old_crash_groups, 0, "group still has a recent report");
    assert_eq!(t.count("crashes"), 1);

    let r = janitor::run_once(&t.state, now + 91 * DAY).unwrap();
    assert_eq!((r.old_crashes, r.old_crash_groups), (1, 1));
    assert_eq!(t.count("crashes"), 0);
    assert_eq!(t.count("crash_groups"), 0);
}

#[tokio::test]
async fn janitor_removes_orphaned_blobs_but_spares_fresh_ones() {
    let t = T::new();
    let (id, _) = new_share(&t).await;
    let blobs = t.dir.path().join("blobs");
    let orphan = blobs.join("orphan.enc");
    let leftover = blobs.join("half-written.tmp");
    let fresh = blobs.join("in-flight.enc");
    for p in [&orphan, &leftover, &fresh] {
        std::fs::write(p, b"ciphertext").unwrap();
    }
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    for p in [&orphan, &leftover] {
        std::fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
    let r = janitor::run_once(&t.state, lemmata_relay::util::now_secs()).unwrap();
    assert_eq!(r.orphan_files, 2);
    assert!(!orphan.exists() && !leftover.exists());
    assert!(
        fresh.exists(),
        "a file younger than the grace period may belong to an upload in flight"
    );
    assert!(t.blob_exists(&id), "referenced blobs are never touched");
}

// symbol retention

fn age(path: &std::path::Path, secs: u64) {
    let when = std::time::SystemTime::now() - std::time::Duration::from_secs(secs);
    std::fs::File::open(path).unwrap().set_modified(when).unwrap();
}

fn symbol_versions(t: &T) -> Vec<String> {
    t.state
        .db
        .with(|c| {
            let mut s = c.prepare("SELECT DISTINCT version FROM symbols ORDER BY version")?;
            let rows = s.query_map([], |r| r.get(0))?;
            rows.collect()
        })
        .unwrap()
}

fn dirs_in(path: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn janitor_keeps_the_newest_two_betas_and_five_stables() {
    let t = T::new();
    let betas = [
        "4.7.0-beta.1",
        "4.7.0-beta.2",
        "4.8.0-beta.1",
        "4.9.0-beta.1",
        "4.9.0-beta.2",
    ];
    let stables = ["4.0.0", "4.1.0", "4.2.0", "4.3.0", "4.4.0", "4.5.0", "4.6.0"];
    for v in betas.iter().chain(&stables).chain(&["nightly"]) {
        for target in ["x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"] {
            let r = t
                .upload_symbols(
                    &format!("version={v}&target={target}&name=lemmata.debug"),
                    Some(SYMBOLS),
                    FIXTURE.to_vec(),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        }
    }
    // a crash of a release about to be pruned, symbolicated while its symbols were around
    let mut c = crash_json("boom", "src/a.rs:1:1");
    c["version"] = json!("4.7.0-beta.1");
    assert_eq!(t.post_json("/api/v1/crashes", c).await.json()["symbolicated"], true);
    let before = health_symbols_bytes(&t).await;

    let r = janitor::run_once(&t.state, lemmata_relay::util::now_secs()).unwrap();
    assert_eq!(r.pruned_symbol_versions, 5, "3 betas + 2 stables: {r:?}");
    assert_eq!(r.symbol_files_removed, 10, "two targets each: {r:?}");
    assert!(r.symbol_bytes_freed > 0);

    let kept = [
        "4.2.0",
        "4.3.0",
        "4.4.0",
        "4.5.0",
        "4.6.0",
        "4.9.0-beta.1",
        "4.9.0-beta.2",
        "nightly",
    ];
    assert_eq!(symbol_versions(&t), kept, "rows");
    assert_eq!(dirs_in(&t.dir.path().join("symbols")), kept, "directories");
    assert_eq!(t.count("symbols"), 16);
    let after = health_symbols_bytes(&t).await;
    assert_eq!(
        before - after,
        r.symbol_bytes_freed,
        "health usage tracks what is on disk"
    );

    // the pruned release's crash keeps its names
    let d = t.admin(Method::GET, "/admin/api/crashes", None).await.json();
    let gid = d["groups"][0]["id"].as_str().unwrap().to_string();
    let d = t
        .admin(Method::GET, &format!("/admin/api/crashes/{gid}"), None)
        .await
        .json();
    assert!(d["reports"][0]["symbolicated_backtrace"]
        .as_str()
        .unwrap()
        .contains("relay_inner_fn"));

    // idempotent, and a new beta pushes out the oldest kept one
    let r = janitor::run_once(&t.state, lemmata_relay::util::now_secs()).unwrap();
    assert_eq!((r.pruned_symbol_versions, r.symbol_files_removed), (0, 0));
    t.upload_symbols(
        "version=4.10.0-beta.1&target=x&name=lemmata.debug",
        Some(SYMBOLS),
        FIXTURE.to_vec(),
    )
    .await;
    let r = janitor::run_once(&t.state, lemmata_relay::util::now_secs()).unwrap();
    assert_eq!(r.pruned_symbol_versions, 1);
    assert!(!t.dir.path().join("symbols/4.9.0-beta.1").exists());
    assert!(t.dir.path().join("symbols/4.9.0-beta.2").exists());
    assert!(t
        .dir
        .path()
        .join("symbols/4.10.0-beta.1/x/lemmata.debug.symcache")
        .exists());
}

async fn health_symbols_bytes(t: &T) -> u64 {
    let j = t.admin(Method::GET, "/admin/api/health", None).await.json();
    j["service"]["disk"]["symbols_bytes"]
        .as_u64()
        .unwrap_or_else(|| panic!("no service.disk.symbols_bytes in {j}"))
}

#[tokio::test]
async fn janitor_sweeps_raw_files_interrupted_writes_and_orphan_indexes() {
    let t = T::new();
    let q = "version=4.9.0-beta.2&target=x86_64-unknown-linux-gnu&name=lemmata-app.debug";
    assert_eq!(
        t.upload_symbols(q, Some(SYMBOLS), FIXTURE.to_vec()).await.status,
        StatusCode::CREATED
    );
    let root = t.dir.path().join("symbols");
    let dir = root.join("4.9.0-beta.2/x86_64-unknown-linux-gnu");
    // what a pre-v4.9.0 release and two OOM-killed uploads left behind
    std::fs::write(dir.join("lemmata-app.debug.orig"), vec![0u8; 4096]).unwrap();
    let orphan_dir = root.join("4.9.0-beta.2/aarch64-unknown-linux-gnu");
    std::fs::create_dir_all(&orphan_dir).unwrap();
    std::fs::write(orphan_dir.join("lemmata-app.debug.orig"), vec![0u8; 1000]).unwrap();
    std::fs::write(orphan_dir.join("lemmata-app.debug.tmp"), vec![0u8; 500]).unwrap();
    age(&orphan_dir.join("lemmata-app.debug.tmp"), 3600);
    std::fs::write(dir.join("other.symcache"), b"no row").unwrap();
    age(&dir.join("other.symcache"), 3600);
    // fresh ones may belong to an upload in flight
    std::fs::write(dir.join("inflight.symcache.tmp"), b"half").unwrap();
    std::fs::write(dir.join("inflight.symcache"), b"row comes next").unwrap();
    std::fs::write(dir.join("README"), b"unknown files are left alone").unwrap();
    age(&orphan_dir, 3600);

    let r = janitor::run_once(&t.state, lemmata_relay::util::now_secs()).unwrap();
    assert_eq!(r.pruned_symbol_versions, 0);
    assert_eq!(r.symbol_files_removed, 4, "{r:?}");
    assert_eq!(r.symbol_bytes_freed, 4096 + 1000 + 500 + 6);
    assert_eq!(
        dirs_in(&dir),
        [
            "README",
            "inflight.symcache",
            "inflight.symcache.tmp",
            "lemmata-app.debug.symcache"
        ]
    );
    assert!(!orphan_dir.exists(), "emptied target directory is removed");
    assert_eq!(t.count("symbols"), 1);

    // symbolication still works off the index alone
    let mut c = crash_json("boom", "src/a.rs:1:1");
    c["version"] = json!("4.9.0-beta.2");
    c["target"] = json!("x86_64-unknown-linux-gnu");
    assert_eq!(t.post_json("/api/v1/crashes", c).await.json()["symbolicated"], true);
}

#[tokio::test]
async fn reupload_replaces_a_legacy_raw_copy() {
    let t = T::new();
    let dir = t.dir.path().join("symbols/4.6.0/x");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("main.orig"), b"legacy").unwrap();
    let r = t
        .upload_symbols("version=4.6.0&target=x", Some(SYMBOLS), FIXTURE.to_vec())
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(dirs_in(&dir), ["main.symcache"]);
}

#[tokio::test]
async fn janitor_report_from_an_older_release_still_restores() {
    let t = T::new();
    t.state
        .db
        .meta_set(
            "janitor_last_report",
            r#"{"expired_shares":1,"old_crashes":0,"old_crash_groups":0,"orphan_files":0,"rate_buckets_pruned":0}"#,
        )
        .unwrap();
    t.state.db.meta_set("janitor_last_run", "1800000000").unwrap();
    let st = janitor::JanitorStatus::restore(&t.state.db, 3600);
    let report = st.last_report.expect("old report parses");
    assert_eq!(report.expired_shares, 1);
    assert_eq!(report.pruned_symbol_versions, 0);
}

#[tokio::test]
async fn janitor_failure_is_visible_in_health() {
    let t = T::new();
    janitor::run_and_record(&t.state, 1_800_000_000).unwrap();
    // break the blobs directory so the sweep fails
    std::fs::remove_dir(t.dir.path().join("blobs")).unwrap();
    assert!(janitor::run_and_record(&t.state, 1_800_000_100).is_err());
    let j = t.get("/api/v1/health").await.json();
    assert_eq!(j["janitor"]["last_ok"], false);
    assert_eq!(j["status"], "degraded");
}

#[tokio::test]
async fn janitor_state_survives_a_restart() {
    let t = T::new();
    janitor::run_and_record(&t.state, 1_800_000_000).unwrap();
    let cfg = t.state.cfg.clone();
    drop(t.app);
    let restarted = AppState::new(cfg).unwrap();
    let st = restarted.janitor.lock().unwrap().clone();
    assert_eq!(st.last_run_at, Some(1_800_000_000));
    assert_eq!(st.last_ok, Some(true));
}

// ------------------------------------------------------------------------------------------
// admin: shares + janitor
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn admin_sees_share_metadata_only_and_can_force_revoke() {
    let t = T::new();
    let salt = URL_SAFE_NO_PAD.encode([5u8; 16]);
    let (r, _) = t.create_share(777, &[("x-password-salt", &salt)]).await;
    let id = r.json()["share_id"].as_str().unwrap().to_string();
    post_comment(&t, &id, "c1", 1, b"secret words").await;
    post_comment(&t, &id, "c2", 1, b"more secret words").await;

    let list = t.admin(Method::GET, "/admin/api/shares", None).await;
    assert_eq!(list.status, StatusCode::OK);
    let s = &list.json()["shares"][0];
    assert_eq!(s["share_id"], id.as_str());
    assert_eq!(s["size"], 777);
    assert_eq!(s["revision"], 1);
    assert_eq!(s["comment_count"], 2);
    assert_eq!(s["password_protected"], true);
    assert!(s["expires_at"].as_i64().unwrap() > 0);
    let text = list.text();
    for forbidden in ["owner", "ciphertext", "nonce", salt.as_str(), "secret"] {
        assert!(!text.contains(forbidden), "admin listing leaks {forbidden}");
    }

    let r = t.admin(Method::DELETE, &format!("/admin/api/shares/{id}"), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(!t.blob_exists(&id));
    assert_eq!(t.count("comments"), 0);
    assert_eq!(
        t.get(&format!("/api/v1/shares/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.admin(Method::DELETE, &format!("/admin/api/shares/{id}"), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn admin_can_trigger_the_janitor() {
    let t = T::new();
    let r = t.admin(Method::POST, "/admin/api/janitor/run", Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["report"]["expired_shares"], 0);
    assert!(t.get("/api/v1/health").await.json()["janitor"]["last_run_at"].is_i64());
}

// ------------------------------------------------------------------------------------------
// v4.8.0 admin: crashes by version, health & backup view
// ------------------------------------------------------------------------------------------

fn crash_on(msg: &str, location: &str, version: &str, os: &str) -> Value {
    let mut c = crash_json(msg, location);
    c["version"] = json!(version);
    c["os"] = json!(os);
    c
}

#[tokio::test]
async fn crashes_can_be_filtered_by_version_os_and_status() {
    let t = T::new();
    // group A: 4.7.0/windows twice + 4.8.0/linux once; group B: 4.8.0/macos once
    for (v, os) in [("4.7.0", "windows"), ("4.7.0", "windows"), ("4.8.0", "linux")] {
        let r = t
            .post_json("/api/v1/crashes", crash_on("bug a", "src/a.rs:1:1", v, os))
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
    }
    let b = t
        .post_json("/api/v1/crashes", crash_on("bug b", "src/b.rs:2:1", "4.8.0", "macos"))
        .await
        .json();
    let gb = b["group_id"].as_str().unwrap();

    let tr = &t;
    let list = |q: &'static str| async move { tr.admin(Method::GET, &format!("/admin/api/crashes{q}"), None).await };

    let all = list("").await.json();
    assert_eq!(all["total"], 2);
    let a = all["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["title"].as_str().unwrap().contains("bug a"))
        .unwrap();
    assert_eq!(a["versions"].as_array().unwrap().len(), 2);
    assert_eq!(a["matched_reports"], 3);

    let v470 = list("?version=4.7.0").await.json();
    assert_eq!(v470["total"], 1);
    assert_eq!(v470["groups"][0]["matched_reports"], 2);

    let v480 = list("?version=4.8.0").await.json();
    assert_eq!(v480["total"], 2);
    let mac = list("?version=4.8.0&os=macos").await.json();
    assert_eq!(mac["total"], 1);
    assert_eq!(mac["groups"][0]["id"], gb);
    assert_eq!(list("?os=freebsd").await.json()["total"], 0);
    // empty values mean "any", like the dashboard's "all" options
    assert_eq!(list("?version=&os=&status=").await.json()["total"], 2);

    t.admin(
        Method::PATCH,
        &format!("/admin/api/crashes/{gb}"),
        Some(json!({ "status": "fixed" })),
    )
    .await;
    assert_eq!(list("?version=4.8.0&status=fixed").await.json()["total"], 1);
    assert_eq!(list("?version=4.7.0&status=fixed").await.json()["total"], 0);

    // filters are validated like the ingest side
    assert_eq!(list("?version=../x").await.status, StatusCode::BAD_REQUEST);
    assert_eq!(list("?status=bogus").await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn crashes_roll_up_per_version_newest_release_first() {
    let t = T::new();
    for (msg, v, os) in [
        ("bug a", "4.9.1", "windows"),
        ("bug a", "4.10.0", "linux"),
        ("bug b", "4.10.0", "windows"),
        ("bug b", "4.10.0", "windows"),
    ] {
        t.post_json("/api/v1/crashes", crash_on(msg, &format!("src/{msg}.rs:1:1"), v, os))
            .await;
    }
    let r = t.admin(Method::GET, "/admin/api/crashes/versions", None).await;
    assert_eq!(r.status, StatusCode::OK);
    let j = r.json();
    let vs = j["versions"].as_array().unwrap();
    assert_eq!(vs.len(), 2);
    assert_eq!(vs[0]["version"], "4.10.0", "numeric, not lexical, order");
    assert_eq!(vs[0]["reports"], 3);
    assert_eq!(vs[0]["groups"], 2);
    assert_eq!(vs[0]["groups_by_status"]["new"], 2);
    assert_eq!(vs[0]["os"].as_array().unwrap().len(), 2);
    assert_eq!(vs[1]["version"], "4.9.1");
    assert_eq!(j["filters"]["versions"], json!(["4.10.0", "4.9.1"]));
    assert_eq!(j["filters"]["os"], json!(["linux", "windows"]));

    let linux = t
        .admin(Method::GET, "/admin/api/crashes/versions?os=linux", None)
        .await
        .json();
    assert_eq!(linux["versions"].as_array().unwrap().len(), 1);
    assert_eq!(linux["versions"][0]["reports"], 1);
    let fixed = t
        .admin(Method::GET, "/admin/api/crashes/versions?status=fixed", None)
        .await
        .json();
    assert!(fixed["versions"].as_array().unwrap().is_empty());

    // admin only, on both mount points
    assert_eq!(
        t.get("/admin/api/crashes/versions").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.get("/api/v1/admin/crashes/versions").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.admin(Method::GET, "/api/v1/admin/crashes/versions", None)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn admin_health_shows_backup_status_and_limits_but_public_health_does_not() {
    let t = T::new();
    assert_eq!(t.get("/admin/api/health").await.status, StatusCode::UNAUTHORIZED);

    let j = t.admin(Method::GET, "/admin/api/health", None).await.json();
    assert_eq!(j["service"]["status"], "ok");
    assert_eq!(j["ops"]["state"], "unknown", "no ops script has reported yet");
    assert_eq!(j["limits"]["max_share_bytes"], 25 * 1024 * 1024);
    assert_eq!(j["limits"]["max_crash_bytes"], 256 * 1024);
    assert_eq!(j["limits"]["share_ttl_days"], json!([1, 7, 14, 30]));
    assert!(j["limits"]["rate_limits"]["crash"]["burst"].is_u64());

    // what the host's relay-backup.sh writes
    let dir = t.dir.path().join("ops-status");
    std::fs::create_dir_all(&dir).unwrap();
    let now = lemmata_relay::util::now_secs();
    std::fs::write(
        dir.join("backup.json"),
        json!({ "ok": true, "last_run_at": now - 60, "last_ok_at": now - 60, "stamp": "20261214T013000Z",
                "size_bytes": 1234, "backups_kept": 3 })
        .to_string(),
    )
    .unwrap();
    let j = t.admin(Method::GET, "/admin/api/health", None).await.json();
    assert_eq!(j["ops"]["backup"]["state"], "ok");
    assert_eq!(j["ops"]["backup"]["stamp"], "20261214T013000Z");
    assert_eq!(j["ops"]["restore_test"]["state"], "unknown");

    std::fs::write(
        dir.join("backup.json"),
        json!({ "ok": false, "last_run_at": now, "last_ok_at": now - 60, "error": "rsync failed" }).to_string(),
    )
    .unwrap();
    let j = t.admin(Method::GET, "/admin/api/health", None).await.json();
    assert_eq!(j["ops"]["backup"]["state"], "failed");
    assert_eq!(j["ops"]["state"], "failed");

    // the public endpoint stays as it was: no ops or limits details for the internet
    let public = t.get("/api/v1/health").await.json();
    assert!(public.get("ops").is_none() && public.get("limits").is_none());
    assert_eq!(public["status"], "ok");
}
