#!/usr/bin/env bash
# Every 5 minutes from cron: is the relay up, and is the disk filling up?
#   * health: public GET $PUBLIC_URL/api/v1/health must be 200 with status ok (degraded = warn), and the
#     container's own healthcheck must say healthy. Two red runs in a row before alerting, so a
#     deploy's ~2 s swap never pages anyone.
#   * disk: the filesystems holding the relay volume and the backups, alert at >= DISK_ALERT_PERCENT.
# Alerts go to ntfy only on state changes (plus a reminder every 6 h while red). Silent when all is well.
set -uo pipefail
export OPS_NAME=monitor
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
mkdir -p "$STATE_DIR"

# ---- health
problem=""
body="$(curl -sS -m 10 -w '\n%{http_code}' "$PUBLIC_URL/api/v1/health" 2>&1)"
code="$(tail -n1 <<<"$body")"; body="$(sed '$d' <<<"$body")"
status="$(jq -r '.status // empty' <<<"$body" 2>/dev/null)"
cstate="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$RELAY_CONTAINER" 2>/dev/null || echo missing)"
if [ "$code" != 200 ]; then problem="public health check returned HTTP ${code:-none} (container: $cstate)"
elif [ "$cstate" != healthy ]; then problem="container $RELAY_CONTAINER is $cstate"
elif [ "$status" = degraded ]; then problem="relay reports degraded: disk $(jq -r '.disk.used_percent' <<<"$body")% of cap, janitor ok=$(jq -r '.janitor.last_ok' <<<"$body")"
elif [ "$status" != ok ]; then problem="unexpected health status '${status}'"
fi
strikes_f="$STATE_DIR/health.strikes"
if [ -z "$problem" ]; then
  echo 0 >"$strikes_f"
  check_state health ok "$PUBLIC_URL/api/v1/health is 200/ok again"
else
  strikes=$(( $(cat "$strikes_f" 2>/dev/null || echo 0) + 1 )); echo "$strikes" >"$strikes_f"
  log "health strike $strikes: $problem"
  [ "$strikes" -ge 2 ] && check_state health fail "$problem"
fi

# ---- disk (each filesystem once)
data_dir="$(relay_data_dir 2>/dev/null || echo /)"
mkdir -p "$BACKUP_ROOT" 2>/dev/null || true
disk_problem=""
disks=""
while read -r pct mnt; do
  pct="${pct%\%}"
  disks+="$mnt ${pct}%, "
  if [ "$pct" -ge "$DISK_ALERT_PERCENT" ]; then
    disk_problem+="$mnt at ${pct}% (threshold ${DISK_ALERT_PERCENT}%); "
  fi
done < <(df -P "$data_dir" "$BACKUP_ROOT" | awk 'NR>1{print $5, $6}' | sort -u)
if [ -n "$disk_problem" ]; then check_state disk fail "${disk_problem%; }"
else check_state disk ok "disk usage back below ${DISK_ALERT_PERCENT}%"
fi

# ---- status for the /admin Health view (red only once it would alert: 2 strikes, or disk)
alerting="${disk_problem%; }"
if [ -n "$problem" ] && [ "$(cat "$strikes_f" 2>/dev/null || echo 0)" -ge 2 ]; then
  alerting="$problem${alerting:+; $alerting}"
fi
if [ -z "$alerting" ]; then
  write_status monitor ok "" "http_code=${code:-0}" "container=$cstate" "host_disks=${disks%, }" \
    "disk_alert_percent=$DISK_ALERT_PERCENT"
else
  write_status monitor fail "$alerting" "http_code=${code:-0}" "container=$cstate" "host_disks=${disks%, }" \
    "disk_alert_percent=$DISK_ALERT_PERCENT"
fi
exit 0
