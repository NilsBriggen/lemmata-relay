#!/usr/bin/env bash
# Install / update the relay's ops tooling on the server (idempotent, touches nothing but these paths):
#
#   /opt/lemmata-relay/ops/            backup, restore test, restore, monitor, token rotation (root 0700)
#   /opt/lemmata-relay/ops/ops.env     alert target, created once (0600), never overwritten
#   /etc/cron.d/lemmata-relay          daily backup, weekly restore test, 5-min monitor
#   /etc/logrotate.d/lemmata-relay     /var/log/lemmata-relay-ops.log
#   /var/backups/lemmata-relay/        backups (0700)
#
#   scripts/install-ops.sh                 install
#   scripts/install-ops.sh --uninstall     remove cron + logrotate + scripts (keeps backups and ops.env)
#
# Uses the same DEPLOY_HOST / DEPLOY_SSH_KEY / DEPLOY_DIR as deploy.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

DEPLOY_HOST="${DEPLOY_HOST:-root@89.149.215.17}"
DEPLOY_SSH_KEY="${DEPLOY_SSH_KEY:-$HOME/.ssh/id_ed25519}"
DEPLOY_DIR="${DEPLOY_DIR:-/opt/lemmata-relay}"
SSH_OPTS=(-i "$DEPLOY_SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10
          -o ControlMaster=auto -o "ControlPath=$HOME/.ssh/relay-deploy-%C" -o ControlPersist=120)
say() { printf '\033[1m==> %s\033[0m\n' "$*"; }

if [ "${1:-}" = --uninstall ]; then
  say "removing ops tooling from $DEPLOY_HOST (backups and ops.env stay)"
  ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" "rm -f /etc/cron.d/lemmata-relay /etc/logrotate.d/lemmata-relay && \
    find '$DEPLOY_DIR/ops' -maxdepth 1 -type f ! -name ops.env -delete"
  exit 0
fi

say "copying ops/ to $DEPLOY_HOST:$DEPLOY_DIR/ops"
tar -C ops -cf - lib.sh relay-backup.sh relay-restore-test.sh relay-restore.sh relay-monitor.sh rotate-token.sh \
    cron.d-lemmata-relay logrotate.d-lemmata-relay ops.env.example \
  | ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" "mkdir -p '$DEPLOY_DIR/ops' && chmod 700 '$DEPLOY_DIR/ops' && \
      tar -C '$DEPLOY_DIR/ops' --no-same-owner -xf -"

say "installing cron + logrotate, preparing backup dir and ops.env"
ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" DEPLOY_DIR="$DEPLOY_DIR" bash -s <<'REMOTE'
set -euo pipefail
cd "$DEPLOY_DIR/ops"
chown -R root:root . && chmod 700 ./*.sh && chmod 600 ./*.example ./*-lemmata-relay
for b in sqlite3 rsync flock jq curl gzip sha256sum; do command -v "$b" >/dev/null || { echo "missing $b" >&2; exit 1; }; done
install -m 0644 -o root -g root logrotate.d-lemmata-relay /etc/logrotate.d/lemmata-relay
install -d -m 0700 /var/backups/lemmata-relay /var/lib/lemmata-relay-ops
touch /var/log/lemmata-relay-ops.log && chmod 0640 /var/log/lemmata-relay-ops.log
# ops.env: created once, never overwritten; reuse the server's existing ntfy topic (value never printed)
python3 - <<'PY'
import os, re
path = "ops.env"
try:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
except FileExistsError:
    print("ops.env exists, left as is"); raise SystemExit
topic = ""
try:
    m = re.search(r'^NTFY_TOPIC="?([A-Za-z0-9_-]+)"?', open("/root/restic-backup.sh").read(), re.M)
    topic = m.group(1) if m else ""
except OSError:
    pass
body = open("ops.env.example").read().replace("NTFY_TOPIC=\n", f"NTFY_TOPIC={topic}\n", 1)
with os.fdopen(fd, "w") as f:
    f.write(body)
print("ops.env created, ntfy topic " + ("copied from restic-backup.sh" if topic else "EMPTY: alerts are only logged"))
PY
# cron last, once everything it calls is in place
install -m 0644 -o root -g root cron.d-lemmata-relay /etc/cron.d/lemmata-relay
echo "installed: $(ls "$DEPLOY_DIR/ops" | tr '\n' ' ')"
REMOTE
say "done. First backup: ssh $DEPLOY_HOST $DEPLOY_DIR/ops/relay-backup.sh && ssh $DEPLOY_HOST $DEPLOY_DIR/ops/relay-restore-test.sh"
