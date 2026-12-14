//! Debug-symbol storage and address symbolication.
//!
//! Layout: `/data/symbols/{version}/{target}/{name}.orig` (the uploaded debug file, unpacked) and
//! `{name}.symcache` (compact lookup index derived from it, used for all lookups).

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
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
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

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

/// Unpack (gzip is detected by magic), validate and index a debug file, then store both forms.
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
        if out.len() > max_unpacked {
            return Err("unpacked symbol file is too large".into());
        }
        out
    } else {
        upload
    };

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
    let mut cache = Vec::new();
    converter
        .serialize(&mut Cursor::new(&mut cache))
        .map_err(|e| format!("could not serialize symbol index: {e}"))?;

    let dir = symbol_dir(root, version, target);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    write_atomic(&dir.join(format!("{name}.orig")), &view).map_err(|e| e.to_string())?;
    write_atomic(&dir.join(format!("{name}.symcache")), &cache).map_err(|e| e.to_string())?;
    Ok(SymbolMeta {
        debug_id: object.debug_id().to_string(),
        size: view.len() as u64,
        cache_size: cache.len() as u64,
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
    // Stored twice (original + index); reserve room for both before doing any work.
    health::ensure_room(&state, body.len() as u64 * 2)?;

    let (root, max) = (state.symbols_dir(), state.cfg.max_symbol_bytes.saturating_mul(4));
    let (v, t, n, data) = (q.version.clone(), q.target.clone(), name.clone(), body.to_vec());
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
