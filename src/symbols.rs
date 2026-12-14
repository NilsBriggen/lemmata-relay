//! Debug-symbol storage and address symbolication.
//!
//! Layout: `/data/symbols/{version}/{target}/{name}.symcache`, the compact lookup index derived
//! from the uploaded debug file. Only the index is stored: the raw `.pdb`/`.debug` upload is
//! converted in memory and dropped (it is larger than the index and never read again). `.orig`
//! files left over from older releases are removed by the janitor.
//!
//! Retention: the janitor keeps the newest [`SYMBOL_KEEP_STABLE`] stable and the newest
//! [`SYMBOL_KEEP_PRERELEASE`] pre-release versions (semver order) and hard-deletes the rest.
//!
//! [`SYMBOL_KEEP_STABLE`]: crate::config::SYMBOL_KEEP_STABLE
//! [`SYMBOL_KEEP_PRERELEASE`]: crate::config::SYMBOL_KEEP_PRERELEASE

use crate::app::Shared;
use crate::auth::SymbolsAuth;
use crate::error::{ApiError, ApiResult};
use crate::health;
use crate::trace::{self, Resolved};
use crate::util::{is_path_component, now_secs};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use flate2::read::GzDecoder;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use symbolic::common::ByteView;
use symbolic::debuginfo::Archive;
use symbolic::demangle::{Demangle, DemangleOptions};
use symbolic::symcache::{SymCache, SymCacheConverter};

pub fn symbol_dir(root: &Path, version: &str, target: &str) -> PathBuf {
    root.join(version).join(target)
}

#[derive(Debug, Clone, PartialEq)]
pub struct SymbolMeta {
    pub debug_id: String,
    pub size: u64,
    pub cache_size: u64,
}

/// Suffix of the stored lookup index.
pub const CACHE_EXT: &str = "symcache";
/// Suffix of raw debug files stored by releases before v4.9.0 (no longer written).
pub const LEGACY_RAW_EXT: &str = "orig";
/// Suffix of in-progress writes (atomic tmp + rename).
pub const TMP_EXT: &str = "tmp";

fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".");
    s.push(TMP_EXT);
    PathBuf::from(s)
}

/// Unpack (gzip is detected by magic), validate and index a debug file, then store the index
/// only. The raw debug file never touches the disk.
pub fn ingest(
    root: &Path,
    version: &str,
    target: &str,
    name: &str,
    upload: Vec<u8>,
    max_unpacked: usize,
) -> Result<SymbolMeta, String> {
    let data = if upload.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        GzDecoder::new(upload.as_slice())
            .take(max_unpacked as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("invalid gzip stream: {e}"))?;
        drop(upload);
        if out.len() > max_unpacked {
            return Err("unpacked symbol file is too large".into());
        }
        out
    } else {
        upload
    };

    let dir = symbol_dir(root, version, target);
    let cache_path = dir.join(format!("{name}.{CACHE_EXT}"));
    let tmp = tmp_path(&cache_path);

    // Scope the raw bytes: they (and the parsed object borrowing them) are freed as soon as the
    // index is serialized. The index streams straight to the tmp file instead of a second buffer.
    let (debug_id, size) = {
        let view = ByteView::from_vec(data);
        let archive = Archive::parse(&view).map_err(|e| format!("not a recognised debug file: {e}"))?;
        let object = archive
            .objects()
            .filter_map(Result::ok)
            .find(|o| o.has_debug_info())
            .or_else(|| archive.objects().filter_map(Result::ok).find(|o| o.has_symbols()))
            .ok_or("debug file contains no debug information or symbols")?;

        let mut converter = SymCacheConverter::new();
        converter
            .process_object(&object)
            .map_err(|e| format!("could not index debug file: {e}"))?;
        let written = (|| -> std::io::Result<()> {
            std::fs::create_dir_all(&dir)?;
            let mut out = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
            converter.serialize(&mut out)?;
            out.into_inner().map_err(|e| e.into_error())?.sync_all()
        })();
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("could not write symbol index: {e}"));
        }
        (object.debug_id().to_string(), view.len() as u64)
    };

    std::fs::rename(&tmp, &cache_path).map_err(|e| e.to_string())?;
    // A re-upload over a pre-v4.9.0 entry: its raw copy is dead weight now.
    let _ = std::fs::remove_file(dir.join(format!("{name}.{LEGACY_RAW_EXT}")));
    let cache_size = std::fs::metadata(&cache_path).map_err(|e| e.to_string())?.len();
    Ok(SymbolMeta {
        debug_id,
        size,
        cache_size,
    })
}

/// All symbol indexes known for one release/target.
pub struct Symbolicator {
    caches: Vec<Vec<u8>>,
}

impl Symbolicator {
    pub fn load(root: &Path, version: &str, target: &str) -> Option<Self> {
        let dir = symbol_dir(root, version, target);
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "symcache"))
            .collect();
        files.sort();
        let caches: Vec<Vec<u8>> = files.iter().filter_map(|p| std::fs::read(p).ok()).collect();
        (!caches.is_empty()).then_some(Self { caches })
    }

    fn lookup(&self, offset: u32) -> Vec<Resolved> {
        for bytes in &self.caches {
            let Ok(cache) = SymCache::parse(bytes) else { continue };
            let found: Vec<Resolved> = cache
                .lookup(u64::from(offset))
                .map(|loc| {
                    let function = loc
                        .function()
                        .name_for_demangling()
                        .try_demangle(DemangleOptions::name_only())
                        .into_owned();
                    Resolved {
                        function,
                        file: loc.file().map(|f| f.full_path()),
                        line: loc.line(),
                    }
                })
                .collect();
            if !found.is_empty() {
                return found;
            }
        }
        Vec::new()
    }

    /// Fill in names for address-only frames. `None` when no frame could be resolved.
    pub fn symbolicate(&self, backtrace: &str, image_base: Option<u64>) -> Option<String> {
        let frames = trace::parse(backtrace);
        let mut resolved: HashMap<usize, Vec<Resolved>> = HashMap::new();
        for (pos, frame) in frames.iter().enumerate() {
            let Some(addr) = frame.addr else { continue };
            let Some(offset) = trace::relative_offset(addr, image_base) else {
                continue;
            };
            let locations = self.lookup(offset);
            if !locations.is_empty() {
                resolved.insert(pos, locations);
            }
        }
        (!resolved.is_empty()).then(|| trace::render(&frames, &resolved))
    }
}

/// Symbolicate every stored report for `(version, target)` that is still raw. Returns how many
/// reports gained names.
pub fn resymbolicate_pending(state: &Shared, version: &str, target: &str) -> ApiResult<usize> {
    let Some(sym) = Symbolicator::load(&state.symbols_dir(), version, target) else {
        return Ok(0);
    };
    let pending: Vec<(String, String, Option<i64>)> = state.db.with(|c| {
        let mut stmt = c.prepare(
            "SELECT id, backtrace, image_base FROM crashes
             WHERE symbolicated = 0 AND version = ?1 AND target = ?2 LIMIT 1000",
        )?;
        let rows = stmt.query_map([version, target], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect()
    })?;
    let mut done = 0;
    for (id, backtrace, base) in pending {
        if let Some(text) = sym.symbolicate(&backtrace, base.map(|b| b as u64)) {
            state.db.with(|c| {
                c.execute(
                    "UPDATE crashes SET symbolicated_backtrace = ?1, symbolicated = 1 WHERE id = ?2",
                    rusqlite::params![text, id],
                )
            })?;
            done += 1;
        }
    }
    Ok(done)
}

#[derive(Deserialize)]
pub struct UploadQuery {
    version: String,
    target: String,
    /// File name inside the release, e.g. `lemmata.pdb`. Defaults to `main`.
    name: Option<String>,
}

/// `POST /api/v1/admin/symbols?version=..&target=..[&name=..]` with the raw (optionally gzipped)
/// debug file as body. Authenticated with `SYMBOLS_TOKEN` (or the admin token).
pub async fn upload(
    State(state): State<Shared>,
    _auth: SymbolsAuth,
    Query(q): Query<UploadQuery>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let name = q.name.unwrap_or_else(|| "main".into());
    if !is_path_component(&q.version, 64) {
        return Err(ApiError::bad("invalid version"));
    }
    if !is_path_component(&q.target, 64) {
        return Err(ApiError::bad("invalid target"));
    }
    if !is_path_component(&name, 128) {
        return Err(ApiError::bad("invalid name"));
    }
    if body.is_empty() {
        return Err(ApiError::bad("empty body"));
    }
    if body.len() > state.cfg.max_symbol_bytes {
        return Err(ApiError::PayloadTooLarge("symbol upload too large".into()));
    }
    // Only the index is stored (smaller than the debug file, but a gzipped upload unpacks to
    // more): reserve twice the upload before doing any work.
    health::ensure_room(&state, body.len() as u64 * 2)?;

    let (root, max) = (state.symbols_dir(), state.cfg.max_symbol_bytes.saturating_mul(4));
    // `Vec::from(Bytes)` reuses the request buffer instead of copying it (peak memory matters:
    // a 110 MB debug file plus its index has to fit the container's 512 MiB).
    let (v, t, n, data) = (q.version.clone(), q.target.clone(), name.clone(), Vec::from(body));
    let meta = tokio::task::spawn_blocking(move || ingest(&root, &v, &t, &n, data, max))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::BadRequest)?;

    state.db.with(|c| {
        c.execute(
            "INSERT INTO symbols(version, target, name, debug_id, size, cache_size, uploaded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(version, target, name) DO UPDATE SET
               debug_id = excluded.debug_id, size = excluded.size,
               cache_size = excluded.cache_size, uploaded_at = excluded.uploaded_at",
            rusqlite::params![
                q.version,
                q.target,
                name,
                meta.debug_id,
                meta.size,
                meta.cache_size,
                now_secs()
            ],
        )
    })?;

    let (st, v, t) = (state.clone(), q.version.clone(), q.target.clone());
    let symbolicated = tokio::task::spawn_blocking(move || resymbolicate_pending(&st, &v, &t))
        .await
        .map_err(ApiError::internal)??;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "version": q.version, "target": q.target, "name": name,
            "debug_id": meta.debug_id, "size": meta.size,
            "symbolicated_reports": symbolicated,
        })),
    ))
}

/// Remove stored files for a release/target (all names). DB rows are the caller's job.
pub fn delete_files(root: &Path, version: &str, target: &str) -> std::io::Result<()> {
    let dir = symbol_dir(root, version, target);
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // drop the version directory too once it is empty
    let _ = std::fs::remove_dir(root.join(version));
    Ok(())
}

// ------------------------------------------------------------------------------------------
// retention
// ------------------------------------------------------------------------------------------

/// Release versions as uploaded by CI (`4.9.0`, `4.9.0-beta.2`, optionally with a `v` prefix).
fn parse_version(v: &str) -> Option<semver::Version> {
    semver::Version::parse(v.strip_prefix(['v', 'V']).unwrap_or(v)).ok()
}

/// Which of `versions` fall outside the retention window: everything but the newest `keep_stable`
/// stable and the newest `keep_prerelease` pre-release versions, by semver precedence. Versions
/// that are not semver are never pruned (an admin can still delete them by hand).
pub fn versions_to_prune(versions: &[String], keep_stable: usize, keep_prerelease: usize) -> Vec<String> {
    let mut stable = Vec::new();
    let mut pre = Vec::new();
    for v in versions {
        if let Some(parsed) = parse_version(v) {
            if parsed.pre.is_empty() {
                stable.push((parsed, v));
            } else {
                pre.push((parsed, v));
            }
        }
    }
    let mut doomed = Vec::new();
    for (mut list, keep) in [(stable, keep_stable), (pre, keep_prerelease)] {
        // newest first; the raw string breaks ties between `4.9.0` and `v4.9.0`
        list.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(a.1)));
        doomed.extend(list.into_iter().skip(keep).map(|(_, v)| v.clone()));
    }
    doomed.sort();
    doomed
}

/// Files and bytes removed from disk.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Freed {
    pub files: u64,
    pub bytes: u64,
}

impl std::ops::AddAssign for Freed {
    fn add_assign(&mut self, o: Self) {
        self.files += o.files;
        self.bytes += o.bytes;
    }
}

fn remove_counted(path: &Path, freed: &mut Freed) -> std::io::Result<()> {
    let len = std::fs::symlink_metadata(path)?.len();
    match std::fs::remove_file(path) {
        Ok(()) => {
            freed.files += 1;
            freed.bytes += len;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn dir_entries(dir: &Path) -> std::io::Result<Vec<std::fs::DirEntry>> {
    match std::fs::read_dir(dir) {
        Ok(rd) => rd.collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Remove everything stored for `version` (all targets). DB rows are the caller's job.
pub fn delete_version(root: &Path, version: &str) -> std::io::Result<Freed> {
    let mut freed = Freed::default();
    let vdir = root.join(version);
    for target in dir_entries(&vdir)? {
        if target.file_type()?.is_dir() {
            for file in dir_entries(&target.path())? {
                if !file.file_type()?.is_dir() {
                    remove_counted(&file.path(), &mut freed)?;
                }
            }
        }
    }
    match std::fs::remove_dir_all(&vdir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(freed)
}

fn older_than(meta: &std::fs::Metadata, grace: Duration) -> bool {
    meta.modified()
        .ok()
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .is_some_and(|age| age >= grace)
}

/// Clean the symbols tree against the `symbols` table (`known` = `(version, target, name)` rows):
/// * legacy raw debug files (`*.orig`) go immediately: lookups only ever read the index;
/// * interrupted writes (`*.tmp`) and indexes without a row go once older than `grace` (an
///   upload writes its file before its row);
/// * empty target/version directories older than `grace` are removed.
///
/// Anything else (unknown names, files at other depths) is left alone.
pub fn sweep_files(root: &Path, known: &HashSet<(String, String, String)>, grace: Duration) -> std::io::Result<Freed> {
    let mut freed = Freed::default();
    for vent in dir_entries(root)? {
        if !vent.file_type()?.is_dir() {
            continue;
        }
        let version = vent.file_name().to_string_lossy().into_owned();
        // judge directory age before sweeping: removing entries bumps its mtime
        let vstale = is_stale(&vent.path(), grace);
        for tent in dir_entries(&vent.path())? {
            if !tent.file_type()?.is_dir() {
                continue;
            }
            let target = tent.file_name().to_string_lossy().into_owned();
            let tstale = is_stale(&tent.path(), grace);
            for fent in dir_entries(&tent.path())? {
                let meta = fent.metadata()?;
                if !meta.is_file() {
                    continue;
                }
                let file = fent.file_name().to_string_lossy().into_owned();
                let doomed = if file.ends_with(&format!(".{LEGACY_RAW_EXT}")) {
                    true
                } else if file.ends_with(&format!(".{TMP_EXT}")) {
                    older_than(&meta, grace)
                } else if let Some(name) = file.strip_suffix(&format!(".{CACHE_EXT}")) {
                    !known.contains(&(version.clone(), target.clone(), name.to_string())) && older_than(&meta, grace)
                } else {
                    false
                };
                if doomed {
                    remove_counted(&fent.path(), &mut freed)?;
                }
            }
            if tstale {
                let _ = std::fs::remove_dir(tent.path());
            }
        }
        if vstale {
            let _ = std::fs::remove_dir(vent.path());
        }
    }
    Ok(freed)
}

/// Directories younger than the grace may belong to an upload in flight (it creates the
/// directory, then the file). `remove_dir` only ever succeeds on empty ones.
fn is_stale(dir: &Path, grace: Duration) -> bool {
    std::fs::metadata(dir).is_ok_and(|m| older_than(&m, grace))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn keeps_newest_two_prereleases_and_five_stables() {
        let versions = s(&[
            "4.7.0-beta.1",
            "4.7.0-beta.2",
            "4.8.0-beta.1",
            "4.9.0-beta.1",
            "4.9.0-beta.2",
            "4.0.0",
            "4.1.0",
            "4.2.0",
            "4.3.0",
            "4.4.0",
            "4.5.0",
            "4.6.0",
        ]);
        assert_eq!(
            versions_to_prune(&versions, 5, 2),
            s(&["4.0.0", "4.1.0", "4.7.0-beta.1", "4.7.0-beta.2", "4.8.0-beta.1"])
        );
    }

    #[test]
    fn orders_by_semver_not_by_string() {
        // lexically "beta.10" < "beta.9" and "4.10.0" < "4.9.0"; semver knows better
        let versions = s(&["4.9.0-beta.9", "4.9.0-beta.10", "4.10.0-alpha.1", "4.9.0-rc.1"]);
        assert_eq!(
            versions_to_prune(&versions, 5, 2),
            s(&["4.9.0-beta.10", "4.9.0-beta.9"])
        );
        let stable = s(&["4.9.0", "4.10.0", "4.11.0", "4.12.0", "4.13.0", "4.14.0"]);
        assert_eq!(versions_to_prune(&stable, 5, 2), s(&["4.9.0"]));
    }

    #[test]
    fn nothing_to_prune_inside_the_window_and_non_semver_is_kept() {
        assert!(versions_to_prune(&s(&["4.9.0-beta.1", "4.9.0", "4.8.0"]), 5, 2).is_empty());
        assert!(versions_to_prune(&[], 5, 2).is_empty());
        let odd = s(&[
            "nightly",
            "1",
            "2024-01-01",
            "v4.9.0-beta.1",
            "4.9.0-beta.2",
            "4.9.0-beta.3",
        ]);
        assert_eq!(versions_to_prune(&odd, 5, 2), s(&["v4.9.0-beta.1"]));
    }

    #[test]
    fn build_metadata_does_not_make_a_prerelease() {
        let versions = s(&["4.9.0+build.7", "4.9.0-beta.1", "4.9.0-beta.2", "4.9.0-beta.3"]);
        assert_eq!(versions_to_prune(&versions, 5, 2), s(&["4.9.0-beta.1"]));
    }
}
