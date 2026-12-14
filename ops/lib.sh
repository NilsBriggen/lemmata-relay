# shellcheck shell=bash
# Shared config + helpers for the lemmata-relay ops scripts (backup, restore test, monitor, rotation).
# Sourced, never executed. Every knob can be overridden from the environment or from $OPS_ENV.
#
# Installed on the server by scripts/install-ops.sh to /opt/lemmata-relay/ops/.

OPS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPS_ENV="${OPS_ENV:-$OPS_DIR/ops.env}"
# ops.env (0600, root) holds the alert target; it is not in git. See ops.env.example.
# shellcheck disable=SC1090
[ -r "$OPS_ENV" ] && . "$OPS_ENV"

RELAY_CONTAINER="${RELAY_CONTAINER:-lemmata-relay}"
RELAY_VOLUME="${RELAY_VOLUME:-lemmata-relay-data}"
RELAY_COMPOSE_DIR="${RELAY_COMPOSE_DIR:-/opt/lemmata-relay}"
APP_UID="${APP_UID:-65532}"
PUBLIC_URL="${PUBLIC_URL:-https://relay.lemmata.briggen.dev}"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/lemmata-relay}"
BACKUP_KEEP_DAYS="${BACKUP_KEEP_DAYS:-14}"   # delete backups older than this ...
BACKUP_KEEP_MIN="${BACKUP_KEEP_MIN:-3}"      # ... but always keep the newest N, whatever their age
RESTORE_TMP_BASE="${RESTORE_TMP_BASE:-/var/tmp}"
STATE_DIR="${STATE_DIR:-/var/lib/lemmata-relay-ops}"
DISK_ALERT_PERCENT="${DISK_ALERT_PERCENT:-80}"
ALERT_REPEAT_SECS="${ALERT_REPEAT_SECS:-21600}"   # re-alert every 6 h while a check stays red
HC_PING="${HC_PING:-/usr/local/bin/hc-ping}"      # healthchecks.io helper already on the server (optional)
NTFY_CONTAINER="${NTFY_CONTAINER:-ntfy}"          # post to the ntfy container directly (works with Traefik down)
NTFY_PUBLIC_URL="${NTFY_PUBLIC_URL:-https://ntfy.briggen.dev}"
NTFY_TOPIC="${NTFY_TOPIC:-}"

log() { printf '[%s] %s: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${OPS_NAME:-relay-ops}" "$*"; }

# Data directory of the relay = the named volume's mountpoint (override with RELAY_DATA_DIR).
relay_data_dir() {
  if [ -n "${RELAY_DATA_DIR:-}" ]; then printf '%s\n' "$RELAY_DATA_DIR"; return; fi
  docker volume inspect "$RELAY_VOLUME" --format '{{.Mountpoint}}'
}

# notify TITLE MESSAGE [PRIORITY] [TAGS]   (never fails the caller, never sends secrets)
notify() {
  local title="$1" msg="$2" prio="${3:-default}" tags="${4:-}"
  log "notify [$prio] $title: $msg"
  [ -n "$NTFY_TOPIC" ] || { log "NTFY_TOPIC unset ($OPS_ENV): alert only logged"; return 0; }
  local ip url
  ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$NTFY_CONTAINER" 2>/dev/null | awk '{print $1}')"
  url="${ip:+http://$ip:80}"; url="${url:-$NTFY_PUBLIC_URL}"
  curl -fsS -m 10 -o /dev/null -H "Title: $title" -H "Priority: $prio" ${tags:+-H "Tags: $tags"} \
       -d "$msg" "$url/$NTFY_TOPIC" 2>/dev/null \
    || curl -fsS -m 10 -o /dev/null -H "Title: $title" -H "Priority: $prio" ${tags:+-H "Tags: $tags"} \
            -d "$msg" "$NTFY_PUBLIC_URL/$NTFY_TOPIC" 2>/dev/null \
    || log "ntfy post failed"
  return 0
}

# hc SLUG [start|fail|<exit code>]   dead man's switch, if the helper exists
hc() { [ -x "$HC_PING" ] && "$HC_PING" "$@" >/dev/null 2>&1; return 0; }

# write_status NAME ok|fail [ERROR] [key=value ...]
# Leaves <relay data>/ops-status/NAME.json for the relay's /admin Health view (read-only there):
#   {"ok", "last_run_at", "last_ok_at", "error", ...key/value pairs}   (integers stay numbers)
# last_ok_at survives failed runs, so the dashboard can say "failing since". World-readable (0644, the
# relay runs as $APP_UID), so never put secrets or user data in it. Never fails the caller.
write_status() {
  local name="$1" result="$2" err="${3:-}" data dir f now ok=false last_ok extra='{}' kv k v
  shift 2; [ $# -gt 0 ] && shift
  data="$(relay_data_dir 2>/dev/null)" || return 0
  [ -n "$data" ] && [ -d "$data" ] || return 0
  dir="$data/ops-status"
  mkdir -p "$dir" 2>/dev/null && chmod 755 "$dir" 2>/dev/null || { log "cannot create $dir"; return 0; }
  f="$dir/$name.json"; now="$(date +%s)"
  last_ok="$(jq -r '.last_ok_at // empty' "$f" 2>/dev/null || true)"
  [[ "$last_ok" =~ ^[0-9]+$ ]] || last_ok=null
  if [ "$result" = ok ]; then ok=true; last_ok="$now"; fi
  for kv in "$@"; do
    k="${kv%%=*}"; v="${kv#*=}"
    if [[ "$v" =~ ^(0|-?[1-9][0-9]{0,17})$ ]]; then
      extra="$(jq -c --arg k "$k" --argjson v "$v" '. + {($k): $v}' <<<"$extra" 2>/dev/null || echo "$extra")"
    else
      extra="$(jq -c --arg k "$k" --arg v "$v" '. + {($k): $v}' <<<"$extra" 2>/dev/null || echo "$extra")"
    fi
  done
  if jq -n --argjson extra "$extra" --argjson ok "$ok" --argjson now "$now" --argjson last_ok "$last_ok" \
       --arg err "$err" \
       '$extra + {ok: $ok, last_run_at: $now, last_ok_at: $last_ok,
                  error: (if $err == "" then null else $err end)}' >"$f.tmp" 2>/dev/null \
     && chmod 644 "$f.tmp" && mv -f "$f.tmp" "$f"; then
    :
  else
    rm -f "$f.tmp"; log "could not write $f"
  fi
  return 0
}

# Alert only when a check changes state (plus a reminder every ALERT_REPEAT_SECS while red).
# check_state NAME ok|fail MESSAGE
check_state() {
  local name="$1" state="$2" msg="$3" f prev="ok" since=0 now
  mkdir -p "$STATE_DIR"; f="$STATE_DIR/$name.state"; now="$(date +%s)"
  [ -r "$f" ] && read -r prev since <"$f"
  if [ "$state" = ok ]; then
    if [ "$prev" != ok ]; then notify "✅ lemmata-relay: $name recovered" "$msg" default white_check_mark; fi
    echo "ok $now" >"$f"
  else
    if [ "$prev" = ok ] || [ $((now - ${since:-0})) -ge "$ALERT_REPEAT_SECS" ]; then
      notify "⛔ lemmata-relay: $name" "$msg" high rotating_light
      echo "fail $now" >"$f"
    fi
  fi
}

# verify_and_restore BACKUP_DIR DEST_DATA_DIR
# Checks SHA256SUMS, unpacks db.sqlite + symbols/ into DEST (must be empty or absent), checks the DB
# (integrity, foreign keys, row counts vs MANIFEST, every symbols row has its files) and hands the
# tree to the app user. Returns non-zero with a message on stderr on the first problem.
verify_and_restore() {
  local src="$1" dest="$2" t want got missing
  [ -f "$src/MANIFEST" ] && [ -f "$src/SHA256SUMS" ] || { echo "not a backup dir: $src" >&2; return 1; }
  (cd "$src" && sha256sum --quiet -c SHA256SUMS) || { echo "checksum mismatch in $src" >&2; return 1; }
  mkdir -p "$dest"
  [ -z "$(ls -A "$dest")" ] || { echo "restore target $dest is not empty" >&2; return 1; }
  gunzip -c "$src/db.sqlite.gz" >"$dest/db.sqlite" || { echo "gunzip failed" >&2; return 1; }
  mkdir -p "$dest/symbols" "$dest/blobs"
  # a real copy: never hard-link restored files to the backup (the chown below would hit both)
  cp -a "$src/symbols/." "$dest/symbols/" || { echo "copying symbols failed" >&2; return 1; }
  [ "$(sqlite3 "$dest/db.sqlite" 'PRAGMA integrity_check;')" = ok ] || { echo "integrity_check failed" >&2; return 1; }
  [ -z "$(sqlite3 "$dest/db.sqlite" 'PRAGMA foreign_key_check;')" ] || { echo "foreign_key_check failed" >&2; return 1; }
  for t in meta crash_groups crashes symbols shares comments; do
    want="$(sed -n "s/^rows_$t=//p" "$src/MANIFEST")"
    got="$(sqlite3 "$dest/db.sqlite" "SELECT count(*) FROM $t;")"
    [ "$want" = "$got" ] || { echo "row count $t: manifest $want, restored $got" >&2; return 1; }
  done
  missing="$(sqlite3 -separator / "$dest/db.sqlite" 'SELECT version, target, name FROM symbols;' \
    | while IFS= read -r p; do
        [ -f "$dest/symbols/$p.orig" ] && [ -f "$dest/symbols/$p.symcache" ] || echo "$p"
      done)"
  [ -z "$missing" ] || { echo "symbols rows without files: $missing" >&2; return 1; }
  chown -R "$APP_UID:$APP_UID" "$dest"
}

# Newest backup directory (complete ones only: in-progress runs live in .partial-*).
latest_backup() {
  find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name '20[0-9][0-9]*T*Z' -printf '%f\n' 2>/dev/null \
    | sort | tail -n 1 | sed "s|^|$BACKUP_ROOT/|"
}
