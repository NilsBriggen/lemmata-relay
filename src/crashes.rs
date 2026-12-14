//! Crash ingest: validate, scrub, symbolicate, group, store.

use crate::app::{ClientIp, Shared};
use crate::config::MAX_REPORTS_PER_GROUP;
use crate::error::{ApiError, ApiResult};
use crate::health;
use crate::ratelimit::Class;
use crate::symbols::Symbolicator;
use crate::util::{is_path_component, now_secs, random_hex, sha256_hex, truncate};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::sync::OnceLock;

#[derive(Deserialize)]
#[serde(untagged)]
enum NumOrStr {
    Num(u64),
    Str(String),
}

#[derive(Deserialize)]
struct CrashReport {
    version: String,
    os: String,
    arch: String,
    target: String,
    #[serde(default)]
    panic_location: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    backtrace: String,
    #[serde(default)]
    app_log_tail: Option<String>,
    /// Load address of the main image, when `backtrace` holds absolute addresses.
    #[serde(default)]
    image_base: Option<NumOrStr>,
}

fn home_re() -> &'static [Regex; 2] {
    static RE: OnceLock<[Regex; 2]> = OnceLock::new();
    RE.get_or_init(|| {
        [
            // Windows first, so `C:\Users\x` / `C:/Users/x` lose their drive letter too
            Regex::new(r#"(?i)(?:[a-z]:)?[\\/]+Users[\\/]+[^\\/\s:"'<>]+"#).expect("static regex"),
            Regex::new(r#"(?i)(?:/home|/Users)/[^/\s:"'<>]+"#).expect("static regex"),
        ]
    })
}

/// Defence in depth: the client already scrubs paths, but home directories are cheap to catch
/// again here, so a buggy or hostile client cannot make us store user names.
pub fn scrub(text: &str) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(text);
    for re in home_re() {
        if re.is_match(&out) {
            out = Cow::Owned(re.replace_all(&out, "~").into_owned());
        }
    }
    out
}

fn number_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"0[xX][0-9a-fA-F]+|\d+").expect("static regex"))
}

/// Stable grouping key: where it panicked (file:line, no column) and what it said (numbers and
/// addresses blanked out). Deliberately independent of version and of symbolication.
pub fn fingerprint(panic_location: &str, message: &str) -> String {
    let location = {
        let loc = panic_location.trim().replace('\\', "/");
        let mut parts = loc.rsplitn(3, ':');
        let (a, b, c) = (parts.next(), parts.next(), parts.next());
        // `file:line:col` → `file:line`; `file:line` and bare `file` stay as they are.
        let file_line = match (a, b, c) {
            (Some(col), Some(line), Some(file)) if col.parse::<u32>().is_ok() && line.parse::<u32>().is_ok() => {
                format!("{file}:{line}")
            }
            _ => loc.clone(),
        };
        let comps: Vec<&str> = file_line.split('/').collect();
        comps[comps.len().saturating_sub(3)..].join("/")
    };
    let first_line = message.lines().next().unwrap_or("").trim();
    let normalised = number_re().replace_all(first_line, "#");
    sha256_hex(format!("{location}\n{normalised}").as_bytes())
}

fn group_title(message: &str, panic_location: &str) -> String {
    let first = message.lines().next().unwrap_or("").trim();
    let title = if first.is_empty() { panic_location.trim() } else { first };
    let title = if title.is_empty() { "(no message)" } else { title };
    truncate(title, 200).to_string()
}

fn parse_image_base(v: Option<NumOrStr>) -> Option<i64> {
    let n = match v? {
        NumOrStr::Num(n) => n,
        NumOrStr::Str(s) => {
            let s = s.trim();
            match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).ok()?,
                None => s.parse().ok()?,
            }
        }
    };
    i64::try_from(n).ok()
}

pub struct Stored {
    pub crash_id: String,
    pub group_id: String,
    pub symbolicated: bool,
}

/// `POST /api/v1/crashes`
pub async fn submit(State(state): State<Shared>, ip: ClientIp, body: Bytes) -> ApiResult<(StatusCode, Json<Value>)> {
    state.rate_limit(Class::Crash, &ip)?;
    let report: CrashReport =
        serde_json::from_slice(&body).map_err(|e| ApiError::bad(format!("invalid crash report JSON: {e}")))?;
    if !is_path_component(&report.version, 64) {
        return Err(ApiError::bad("invalid version"));
    }
    if !is_path_component(&report.target, 64) {
        return Err(ApiError::bad("invalid target"));
    }
    if report.os.is_empty() || report.os.len() > 64 || report.arch.is_empty() || report.arch.len() > 64 {
        return Err(ApiError::bad("invalid os/arch"));
    }
    health::ensure_room(&state, body.len() as u64 * 2)?;

    let st = state.clone();
    let stored = tokio::task::spawn_blocking(move || store(&st, report, now_secs()))
        .await
        .map_err(ApiError::internal)??;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "crash_id": stored.crash_id, "group_id": stored.group_id, "symbolicated": stored.symbolicated })),
    ))
}

/// Blocking part of ingest, separated so tests can call it with a fixed clock.
fn store(state: &Shared, report: CrashReport, now: i64) -> ApiResult<Stored> {
    let panic_location = scrub(truncate(&report.panic_location, 1024)).into_owned();
    let message = scrub(&report.message).into_owned();
    let backtrace = scrub(&report.backtrace).into_owned();
    let log_tail = scrub(report.app_log_tail.as_deref().unwrap_or("")).into_owned();
    let image_base = parse_image_base(report.image_base);

    let symbolicated_backtrace = Symbolicator::load(&state.symbols_dir(), &report.version, &report.target)
        .and_then(|s| s.symbolicate(&backtrace, image_base.map(|b| b as u64)));

    let fp = fingerprint(&panic_location, &message);
    let title = group_title(&message, &panic_location);
    let crash_id = random_hex::<12>();

    let group_id = state.db.with(|c| {
        let tx = c.transaction()?;
        let existing: Option<String> = tx
            .query_row("SELECT id FROM crash_groups WHERE fingerprint = ?1", [&fp], |r| r.get(0))
            .ok();
        let group_id = match existing {
            Some(id) => {
                tx.execute(
                    "UPDATE crash_groups SET count = count + 1, last_seen = ?2, last_version = ?3 WHERE id = ?1",
                    rusqlite::params![id, now, report.version],
                )?;
                id
            }
            None => {
                let id = random_hex::<8>();
                tx.execute(
                    "INSERT INTO crash_groups(id, fingerprint, title, panic_location, status, count, first_seen, last_seen, last_version)
                     VALUES (?1, ?2, ?3, ?4, 'new', 1, ?5, ?5, ?6)",
                    rusqlite::params![id, fp, title, panic_location, now, report.version],
                )?;
                id
            }
        };
        tx.execute(
            "INSERT INTO crashes(id, group_id, received_at, version, os, arch, target, panic_location, message,
                                 backtrace, image_base, symbolicated_backtrace, symbolicated, app_log_tail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            rusqlite::params![
                crash_id,
                group_id,
                now,
                report.version,
                truncate(&report.os, 64),
                truncate(&report.arch, 64),
                report.target,
                panic_location,
                message,
                backtrace,
                image_base,
                symbolicated_backtrace,
                i64::from(symbolicated_backtrace.is_some()),
                log_tail,
            ],
        )?;
        tx.execute(
            "DELETE FROM crashes WHERE group_id = ?1 AND id NOT IN (
                 SELECT id FROM crashes WHERE group_id = ?1 ORDER BY received_at DESC, rowid DESC LIMIT ?2)",
            rusqlite::params![group_id, MAX_REPORTS_PER_GROUP],
        )?;
        tx.commit()?;
        Ok(group_id)
    })?;

    Ok(Stored {
        crash_id,
        group_id,
        symbolicated: symbolicated_backtrace.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_removes_home_directories() {
        assert_eq!(scrub("at /home/alice/src/x.rs:1"), "at ~/src/x.rs:1");
        assert_eq!(scrub("/Users/Bob/Library/x"), "~/Library/x");
        assert_eq!(scrub(r"C:\Users\Carol\AppData\x.log"), r"~\AppData\x.log");
        assert_eq!(scrub("C:/Users/dave/x"), "~/x");
        assert_eq!(scrub("/usr/lib/x.so"), "/usr/lib/x.so");
        assert!(matches!(scrub("nothing to do"), Cow::Borrowed(_)));
    }

    #[test]
    fn fingerprint_ignores_column_numbers_addresses_and_versions() {
        let a = fingerprint(
            "src/render.rs:41:9",
            "index out of bounds: the len is 3 but the index is 7",
        );
        let b = fingerprint(
            "src/render.rs:41:13",
            "index out of bounds: the len is 5 but the index is 9",
        );
        assert_eq!(a, b);
        let c = fingerprint(
            "src/render.rs:42:9",
            "index out of bounds: the len is 3 but the index is 7",
        );
        assert_ne!(a, c, "different line, different bug");
        let d = fingerprint("src/render.rs:41:9", "called `Option::unwrap()` on a `None` value");
        assert_ne!(a, d);
    }

    #[test]
    fn fingerprint_normalises_paths() {
        let a = fingerprint(r"C:\build\lemmata\src\render.rs:41:9", "boom 0x10");
        let b = fingerprint("/ci/work/lemmata/src/render.rs:41:9", "boom 0x99");
        assert_eq!(a, b, "only the last three path components count");
    }

    #[test]
    fn fingerprint_handles_missing_location() {
        let a = fingerprint("", "boom");
        assert_eq!(a, fingerprint("  ", "boom"));
        assert_ne!(a, fingerprint("", "bang"));
    }

    #[test]
    fn titles_fall_back_gracefully() {
        assert_eq!(group_title("line one\nline two", "x.rs:1"), "line one");
        assert_eq!(group_title("", "x.rs:1:2"), "x.rs:1:2");
        assert_eq!(group_title("", ""), "(no message)");
        assert_eq!(group_title(&"é".repeat(300), "").len(), 200);
    }

    #[test]
    fn image_base_accepts_hex_strings_and_numbers() {
        assert_eq!(parse_image_base(Some(NumOrStr::Str("0x10".into()))), Some(16));
        assert_eq!(parse_image_base(Some(NumOrStr::Str("16".into()))), Some(16));
        assert_eq!(parse_image_base(Some(NumOrStr::Num(16))), Some(16));
        assert_eq!(parse_image_base(Some(NumOrStr::Str("zz".into()))), None);
        assert_eq!(parse_image_base(None), None);
    }
}
