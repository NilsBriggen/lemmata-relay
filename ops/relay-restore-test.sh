#!/usr/bin/env bash
# Prove a backup is restorable: verify it, restore it into a throw-away temp dir, then boot the
# currently deployed relay image on that copy (no network, read-only, non-root, like prod) and wait
# for its healthcheck. Touches nothing live; the temp dir and container are always removed.
#
#   relay-restore-test.sh                 test the newest backup
#   relay-restore-test.sh <backup dir>    test a specific one
set -euo pipefail
export OPS_NAME=restore-test
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
umask 077

SRC="${1:-$(latest_backup)}"
TEST_CONTAINER="${RELAY_CONTAINER}-restoretest"
TMP=""
cleanup() {
  docker rm -f "$TEST_CONTAINER" >/dev/null 2>&1 || true
  [ -n "$TMP" ] && rm -rf "$TMP"
}
trap cleanup EXIT
fail() {
  log "FAILED: $*"
  hc lemmata-relay-restore-test fail
  notify "⛔ lemmata-relay restore test FAILED" "$* (backup ${SRC##*/})" high rotating_light
  write_status restore-test fail "$*" "backup=${SRC##*/}" "image=${IMAGE:-unknown}"
  exit 1
}

hc lemmata-relay-restore-test start
IMAGE=""
[ -n "$SRC" ] && [ -d "$SRC" ] || fail "no backup found in $BACKUP_ROOT"
IMAGE="${RESTORE_TEST_IMAGE:-$(docker inspect --format '{{.Config.Image}}' "$RELAY_CONTAINER" 2>/dev/null || true)}"
[ -n "$IMAGE" ] || fail "cannot tell which image to test with (is $RELAY_CONTAINER running?)"

need_kb=$(( $(du -sk "$SRC" | cut -f1) * 4 + 10240 ))   # unpacked DB + a full symbols copy, with margin
free_kb="$(df -Pk "$RESTORE_TMP_BASE" | awk 'NR==2{print $4}')"
[ "$free_kb" -gt "$need_kb" ] || fail "not enough space in $RESTORE_TMP_BASE (${free_kb} KiB free, need ${need_kb})"

TMP="$(mktemp -d "$RESTORE_TMP_BASE/lemmata-relay-restore.XXXXXX")"
chmod 711 "$TMP"
log "restoring ${SRC##*/} into $TMP/data"
err="$(verify_and_restore "$SRC" "$TMP/data" 2>&1)" || fail "verify/restore: $err"

# Boot the app on the restored copy. Random throw-away tokens; no published port, no Traefik labels.
docker rm -f "$TEST_CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$TEST_CONTAINER" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user "$APP_UID:$APP_UID" --memory 256m --pids-limit 128 \
  -e ADMIN_TOKEN="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" \
  -e SYMBOLS_TOKEN="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" \
  -e JANITOR_INTERVAL_SECS=86400 \
  -v "$TMP/data:/data" "$IMAGE" >/dev/null || fail "could not start a test container from $IMAGE"

state=starting
for _ in $(seq 1 120); do
  state="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$TEST_CONTAINER" 2>/dev/null || echo gone)"
  case "$state" in healthy|unhealthy|exited|dead|gone) break ;; esac
  sleep 0.25
done
if [ "$state" != healthy ]; then
  log "test container state: $state; last log lines:"; docker logs --tail 20 "$TEST_CONTAINER" 2>&1 | sed 's/^/    /' || true
  fail "relay did not become healthy on the restored data ($state)"
fi
docker exec "$TEST_CONTAINER" /usr/local/bin/lemmata-relay --healthcheck || fail "healthcheck probe failed"
docker stop -t 5 "$TEST_CONTAINER" >/dev/null

# after a clean shutdown the app must still see everything that was restored
syms="$(sqlite3 "$TMP/data/db.sqlite" 'SELECT count(*) FROM symbols;')"
[ "$syms" = "$(sed -n 's/^rows_symbols=//p' "$SRC/MANIFEST")" ] || fail "symbols rows changed after boot"

log "ok: ${SRC##*/} verified (checksums, integrity, row counts, symbol files) and served healthy by $IMAGE ($(grep -E '^rows_(crash_groups|crashes|symbols)=' "$SRC/MANIFEST" | tr '\n' ' '))"
write_status restore-test ok "" "backup=${SRC##*/}" "image=$IMAGE" \
  "rows_crashes=$(sed -n 's/^rows_crashes=//p' "$SRC/MANIFEST")" "rows_symbols=$syms"
hc lemmata-relay-restore-test 0
