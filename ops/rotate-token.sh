#!/usr/bin/env bash
# Rotate ADMIN_TOKEN or SYMBOLS_TOKEN in $RELAY_COMPOSE_DIR/.env without ever printing it.
#
#   rotate-token.sh ADMIN_TOKEN|SYMBOLS_TOKEN
#
# Keeps a 0600 copy of the old .env (.env.bak-<stamp>), writes a fresh 40-char token, re-creates the
# container (env_file is only read at create time; ~2 s blip, same as a deploy) and waits for healthy.
# The old token stops working at that moment. Read the new one with:
#   ssh root@89.149.215.17 "sed -n 's/^ADMIN_TOKEN=//p' /opt/lemmata-relay/.env"
set -euo pipefail
export OPS_NAME=rotate-token
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
umask 077

KEY="${1:-}"
case "$KEY" in ADMIN_TOKEN|SYMBOLS_TOKEN) ;; *) sed -n '2,9p' "$0"; exit 2 ;; esac
ENV_FILE="$RELAY_COMPOSE_DIR/.env"
[ -f "$ENV_FILE" ] || { log "no $ENV_FILE"; exit 1; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
cp -p "$ENV_FILE" "$ENV_FILE.bak-$STAMP"
chmod 600 "$ENV_FILE.bak-$STAMP"
# new value is generated and written inside python; it never touches argv, the log or the terminal
KEY="$KEY" ENV_FILE="$ENV_FILE" python3 - <<'PY'
import os, secrets, string, tempfile
key, path = os.environ["KEY"], os.environ["ENV_FILE"]
alphabet = string.ascii_letters + string.digits
token = "".join(secrets.choice(alphabet) for _ in range(40))
lines = open(path).read().splitlines()
found = False
for i, line in enumerate(lines):
    if line.startswith(key + "="):
        lines[i] = f"{key}={token}"; found = True
if not found:
    lines.append(f"{key}={token}")
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".env.")
with os.fdopen(fd, "w") as f:
    f.write("\n".join(lines) + "\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
PY

(cd "$RELAY_COMPOSE_DIR" && docker compose up -d --no-deps --force-recreate relay >/dev/null)
for _ in $(seq 1 120); do
  if [ "$(docker inspect --format '{{.State.Health.Status}}' "$RELAY_CONTAINER" 2>/dev/null)" = healthy ]; then
    log "ok: $KEY rotated, relay healthy (old .env kept as $ENV_FILE.bak-$STAMP, delete it when done)"
    exit 0
  fi
  sleep 0.25
done
log "ERROR: relay not healthy after rotation; old file: $ENV_FILE.bak-$STAMP"
exit 1
