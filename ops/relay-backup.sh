#!/usr/bin/env bash
# Daily online-safe backup of the relay's state: SQLite (sqlite3 .backup, safe while the relay writes)
# + the symbols tree. Shares and their comments are NOT kept (they are ephemeral and promised to be
# hard-deleted on expiry, see /privacy), so they are deleted from the backup copy and VACUUMed out.
#
#   relay-backup.sh            back up, verify the copy, prune old backups
#
# Layout:  $BACKUP_ROOT/<UTC stamp>/{db.sqlite.gz, symbols/, MANIFEST, SHA256SUMS}
#          symbols/ is hard-linked against the previous backup (rsync --link-dest): unchanged files cost
#          nothing. Runs build in $BACKUP_ROOT/.partial-* and are renamed only when complete.
set -euo pipefail
export OPS_NAME=backup
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
umask 077

exec 9>"${LOCK_FILE:-/var/lock/lemmata-relay-backup.lock}"
flock -n 9 || { log "another backup is running; exiting"; exit 0; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
PART=""
fail() {
  log "ERROR: $*"
  hc lemmata-relay-backup fail
  notify "⛔ lemmata-relay backup FAILED" "$* (stamp $STAMP)" high rotating_light
  write_status backup fail "$*" "stamp=$STAMP"
  [ -n "$PART" ] && rm -rf "$PART"
  exit 1
}
trap 'fail "unexpected error at line $LINENO"' ERR

hc lemmata-relay-backup start
DATA="$(relay_data_dir)" || fail "volume $RELAY_VOLUME not found"
[ -f "$DATA/db.sqlite" ] || fail "no $DATA/db.sqlite"
mkdir -p "$BACKUP_ROOT"; chmod 700 "$BACKUP_ROOT"
PREV="$(latest_backup)"
PART="$BACKUP_ROOT/.partial-$STAMP"
mkdir -p "$PART"
log "start: $DATA -> $BACKUP_ROOT/$STAMP"

# 1. SQLite first, symbols second: an upload writes its files before its row, so every row in the
#    snapshot has its files in the later file copy (an extra, newer file is harmless).
#    Running as root is fine: if sqlite has to create -wal/-shm it chowns them to the DB owner.
sqlite3 "$DATA/db.sqlite" ".timeout 10000" ".backup '$PART/db.sqlite'" || fail "sqlite3 .backup failed"
sqlite3 "$PART/db.sqlite" \
  "PRAGMA foreign_keys=ON; DELETE FROM comments; DELETE FROM shares; PRAGMA journal_mode=DELETE; VACUUM;" >/dev/null \
  || fail "could not strip shares from the copy"
[ "$(sqlite3 "$PART/db.sqlite" 'PRAGMA integrity_check;')" = ok ] || fail "integrity_check of the copy is not ok"

# 2. symbols (atomic tmp+rename writes in the app, so skip *.tmp)
mkdir -p "$PART/symbols"
if [ -d "$DATA/symbols" ]; then
  rsync -a --delete --exclude '*.tmp' ${PREV:+--link-dest="$PREV/symbols"} "$DATA/symbols/" "$PART/symbols/" \
    || fail "rsync of symbols failed"
fi

# 3. manifest (counts are re-checked by the restore test) + checksums
{
  echo "stamp=$STAMP"
  echo "source=$DATA"
  echo "image=$(docker inspect --format '{{.Config.Image}}' "$RELAY_CONTAINER" 2>/dev/null || echo unknown)"
  echo "sqlite_version=$(sqlite3 --version | awk '{print $1}')"
  for t in meta crash_groups crashes symbols shares comments; do
    echo "rows_$t=$(sqlite3 "$PART/db.sqlite" "SELECT count(*) FROM $t;")"
  done
  echo "symbol_files=$(find "$PART/symbols" -type f | wc -l)"
  echo "db_bytes=$(stat -c %s "$PART/db.sqlite")"
} >"$PART/MANIFEST"
gzip -6 "$PART/db.sqlite"
(cd "$PART" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 -r sha256sum >SHA256SUMS)

# 4. the live data dir must not have picked up root-owned files from us
if [ -n "$(find "$DATA" -maxdepth 1 -user 0 -name 'db.sqlite*')" ]; then
  fail "root-owned db files appeared in $DATA (relay could not write): fix with chown $APP_UID:$APP_UID"
fi

mv "$PART" "$BACKUP_ROOT/$STAMP"; PART=""
log "ok: $BACKUP_ROOT/$STAMP ($(du -sh "$BACKUP_ROOT/$STAMP" | cut -f1), $(grep -E '^rows_(crashes|symbols)=' "$BACKUP_ROOT/$STAMP/MANIFEST" | tr '\n' ' '))"

# 5. retention: older than BACKUP_KEEP_DAYS goes, except the newest BACKUP_KEEP_MIN
find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name '.partial-*' -mmin +360 -exec rm -rf {} + || true
mapfile -t ALL < <(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name '20[0-9][0-9]*T*Z' -printf '%f\n' | sort -r)
cutoff="$(date -u -d "-$BACKUP_KEEP_DAYS days" +%Y%m%dT%H%M%SZ)"
pruned=0
for i in "${!ALL[@]}"; do
  [ "$i" -lt "$BACKUP_KEEP_MIN" ] && continue
  if [[ "${ALL[$i]}" < "$cutoff" ]]; then rm -rf "${BACKUP_ROOT:?}/${ALL[$i]}"; pruned=$((pruned + 1)); fi
done
log "retention: kept $(( ${#ALL[@]} - pruned )), pruned $pruned (keep ${BACKUP_KEEP_DAYS}d, min $BACKUP_KEEP_MIN)"
manifest() { sed -n "s/^$1=//p" "$BACKUP_ROOT/$STAMP/MANIFEST"; }
write_status backup ok "" "stamp=$STAMP" \
  "size_bytes=$(du -sb "$BACKUP_ROOT/$STAMP" | cut -f1)" \
  "rows_crash_groups=$(manifest rows_crash_groups)" "rows_crashes=$(manifest rows_crashes)" \
  "rows_symbols=$(manifest rows_symbols)" "symbol_files=$(manifest symbol_files)" \
  "backups_kept=$(( ${#ALL[@]} - pruned ))" "keep_days=$BACKUP_KEEP_DAYS" \
  "backup_fs_free_bytes=$(df -PB1 "$BACKUP_ROOT" | awk 'NR==2{print $4}')"
hc lemmata-relay-backup 0
