#!/usr/bin/env bash
# Restore a backup into the LIVE relay. Destructive, so it refuses to run without --yes.
#
#   relay-restore.sh <backup dir> --yes
#
# What it does: verifies the backup in a temp dir first (same checks as the restore test), stops the
# relay, moves the current data aside to $BACKUP_ROOT/pre-restore-<stamp>/ (nothing is deleted),
# swaps the restored tree in, starts the relay and waits for healthy. If the relay does not come up,
# the previous data is moved back and the relay restarted on it.
# Note: shares are not in backups (by design); every open review link is gone after a restore.
set -euo pipefail
export OPS_NAME=restore
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
umask 077

SRC="${1:-}"; [ "${2:-}" = --yes ] || { sed -n '2,11p' "$0"; exit 2; }
[ -d "$SRC" ] || { log "no such backup: $SRC"; exit 2; }
SRC="$(cd "$SRC" && pwd)"
DATA="$(relay_data_dir)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ASIDE="$BACKUP_ROOT/pre-restore-$STAMP"
STAGE="$(dirname "$DATA")/restore-$STAMP"     # same filesystem as the volume: the swap is a rename
compose() { (cd "$RELAY_COMPOSE_DIR" && docker compose "$@"); }
wait_healthy() {
  for _ in $(seq 1 120); do
    [ "$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$RELAY_CONTAINER" 2>/dev/null)" = healthy ] && return 0
    sleep 0.25
  done
  return 1
}

log "verifying ${SRC##*/} into $STAGE"
verify_and_restore "$SRC" "$STAGE" || { rm -rf "$STAGE"; log "backup failed verification; live data untouched"; exit 1; }

log "stopping $RELAY_CONTAINER, moving current data to $ASIDE"
compose stop relay >/dev/null
mkdir -p "$ASIDE"
find "$DATA" -mindepth 1 -maxdepth 1 -exec mv -t "$ASIDE/" {} +
find "$STAGE" -mindepth 1 -maxdepth 1 -exec mv -t "$DATA/" {} +
rmdir "$STAGE"
chown "$APP_UID:$APP_UID" "$DATA"

compose up -d --no-deps relay >/dev/null
if wait_healthy; then
  log "ok: restored ${SRC##*/}; previous data kept in $ASIDE (delete it once you are happy)"
  exit 0
fi
log "relay unhealthy on the restored data: putting the previous data back"
compose stop relay >/dev/null
mkdir -p "$ASIDE.failed"
find "$DATA" -mindepth 1 -maxdepth 1 -exec mv -t "$ASIDE.failed/" {} +
find "$ASIDE" -mindepth 1 -maxdepth 1 -exec mv -t "$DATA/" {} +
compose up -d --no-deps relay >/dev/null
wait_healthy && log "rolled back to the previous data (failed restore kept in $ASIDE.failed)" \
             || log "ERROR: relay still unhealthy after rollback, check docker logs $RELAY_CONTAINER"
exit 1
