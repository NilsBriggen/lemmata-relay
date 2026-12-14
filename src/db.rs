//! SQLite storage (WAL mode) and schema.

use crate::error::{ApiError, ApiResult};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS crash_groups (
    id             TEXT PRIMARY KEY,
    fingerprint    TEXT NOT NULL UNIQUE,
    title          TEXT NOT NULL,
    panic_location TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','triaged','fixed')),
    count          INTEGER NOT NULL DEFAULT 0,
    first_seen     INTEGER NOT NULL,
    last_seen      INTEGER NOT NULL,
    last_version   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS crashes (
    id                     TEXT PRIMARY KEY,
    group_id               TEXT NOT NULL REFERENCES crash_groups(id) ON DELETE CASCADE,
    received_at            INTEGER NOT NULL,
    version                TEXT NOT NULL,
    os                     TEXT NOT NULL,
    arch                   TEXT NOT NULL,
    target                 TEXT NOT NULL,
    panic_location         TEXT NOT NULL DEFAULT '',
    message                TEXT NOT NULL DEFAULT '',
    backtrace              TEXT NOT NULL DEFAULT '',
    image_base             INTEGER,
    symbolicated_backtrace TEXT,
    symbolicated           INTEGER NOT NULL DEFAULT 0,
    app_log_tail           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS crashes_group_idx    ON crashes(group_id, received_at);
CREATE INDEX IF NOT EXISTS crashes_received_idx ON crashes(received_at);
CREATE INDEX IF NOT EXISTS crashes_pending_idx  ON crashes(symbolicated, version, target);

CREATE TABLE IF NOT EXISTS symbols (
    version     TEXT NOT NULL,
    target      TEXT NOT NULL,
    name        TEXT NOT NULL,
    debug_id    TEXT NOT NULL DEFAULT '',
    size        INTEGER NOT NULL,
    cache_size  INTEGER NOT NULL,
    uploaded_at INTEGER NOT NULL,
    PRIMARY KEY (version, target, name)
);

CREATE TABLE IF NOT EXISTS shares (
    id            TEXT PRIMARY KEY,
    owner_hash    TEXT NOT NULL,
    revision      INTEGER NOT NULL DEFAULT 1,
    ttl_days      INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    blob_size     INTEGER NOT NULL,
    nonce         TEXT NOT NULL,
    password_salt TEXT
);
CREATE INDEX IF NOT EXISTS shares_expiry_idx ON shares(expires_at);

CREATE TABLE IF NOT EXISTS comments (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    share_id   TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    comment_id TEXT NOT NULL,
    revision   INTEGER NOT NULL,
    nonce      TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (share_id, comment_id)
);
";

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    path: PathBuf,
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        // auto_vacuum only takes effect on a fresh database, before the first table exists.
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        // Deleted content is overwritten with zeroes: "hard delete" also means inside the DB file.
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: path.to_path_buf(),
        })
    }

    pub fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `f` with the connection locked. Keep it short and never `.await` inside.
    pub fn with<T>(&self, f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>) -> ApiResult<T> {
        let mut conn = self.lock();
        f(&mut conn).map_err(ApiError::from)
    }

    /// Size of the database file plus its WAL, in bytes.
    pub fn file_bytes(&self) -> u64 {
        let size = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let mut wal = self.path.clone().into_os_string();
        wal.push("-wal");
        size(&self.path) + size(Path::new(&wal))
    }

    pub fn meta_get(&self, key: &str) -> Option<String> {
        self.lock()
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .ok()
    }

    pub fn meta_set(&self, key: &str, value: &str) -> ApiResult<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [key, value],
            )
            .map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_in_wal_mode_with_foreign_keys() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("db.sqlite")).unwrap();
        let mode: String = db.lock().query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
        let fk: i64 = db.lock().query_row("PRAGMA foreign_keys", [], |r| r.get(0)).unwrap();
        assert_eq!(fk, 1);
        let sd: i64 = db.lock().query_row("PRAGMA secure_delete", [], |r| r.get(0)).unwrap();
        assert_eq!(sd, 1);
    }

    #[test]
    fn meta_roundtrip_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        {
            let db = Db::open(&path).unwrap();
            assert_eq!(db.meta_get("k"), None);
            db.meta_set("k", "v1").unwrap();
            db.meta_set("k", "v2").unwrap();
        }
        let db = Db::open(&path).unwrap();
        assert_eq!(db.meta_get("k").as_deref(), Some("v2"));
    }
}
