#!/usr/bin/env bash
# Build locally, ship a tiny image, swap the container. The VPS never compiles anything.
#
#   scripts/deploy.sh                 build + ship + swap + verify
#   scripts/deploy.sh --skip-build    reuse dist/lemmata-relay
#   scripts/deploy.sh --measure       also probe the public health URL every 100 ms during the swap,
#                                     from here and from the server (the gate), and report the outage
#
# Environment (all optional):
#   DEPLOY_HOST      ssh target                          [root@89.149.215.17]
#   DEPLOY_SSH_KEY   private key                         [~/.ssh/id_ed25519]
#   DEPLOY_DIR       compose directory on the server     [/opt/lemmata-relay]
#   PUBLIC_URL       base URL for the external check     [https://relay.lemmata.briggen.dev]
#   DEPLOY_MODE      ssh | local  (local = run the swap on this machine's Docker; for rehearsals)
#   MAX_DOWNTIME_S   fail --measure above this           [3]
#   CURL_OPTS        extra curl flags for the public probes (e.g. -k --resolve host:port:ip for rehearsals)
#   SKIP_PUBLIC_CHECK=1  skip the external health check (no Traefik in front)
#
# The server needs, once: $DEPLOY_DIR/.env (ADMIN_TOKEN, SYMBOLS_TOKEN, PRIVACY_CONTACT, see
# .env.example) and Docker with the compose plugin. This script never writes or prints secrets.
set -euo pipefail
cd "$(dirname "$0")/.."

DEPLOY_HOST="${DEPLOY_HOST:-root@89.149.215.17}"
DEPLOY_SSH_KEY="${DEPLOY_SSH_KEY:-$HOME/.ssh/id_ed25519}"
DEPLOY_DIR="${DEPLOY_DIR:-/opt/lemmata-relay}"
PUBLIC_URL="${PUBLIC_URL:-https://relay.lemmata.briggen.dev}"
DEPLOY_MODE="${DEPLOY_MODE:-ssh}"
MAX_DOWNTIME_S="${MAX_DOWNTIME_S:-3}"
SKIP_BUILD=0
MEASURE=0
for arg in "$@"; do
  case "$arg" in
    --skip-build) SKIP_BUILD=1 ;;
    --measure) MEASURE=1 ;;
    -h|--help) sed -n "2,21p" "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

SSH_OPTS=(-i "$DEPLOY_SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10
          -o ControlMaster=auto -o "ControlPath=$HOME/.ssh/relay-deploy-%C" -o ControlPersist=120)
# (ControlPath lives in ~/.ssh, not $TMPDIR: unix socket paths must stay < 108 bytes, and a long
#  TMPDIR breaks ssh with "ControlPath too long".)

# run COMMAND on the target (ssh or local shell)
remote() {
  if [ "$DEPLOY_MODE" = local ]; then bash -c "$1"; else ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" "$1"; fi
}

# ---------------------------------------------------------------- 1. build
if [ "$SKIP_BUILD" = 0 ]; then
  say "building release binary (local, in rust:1-bookworm)"
  scripts/build-release.sh
fi
[ -x dist/lemmata-relay ] || die "dist/lemmata-relay missing; run without --skip-build"

# ---------------------------------------------------------------- 2. image
REV="$(git rev-parse --short HEAD 2>/dev/null || echo nogit)"
git diff --quiet HEAD 2>/dev/null || REV="$REV-dirty"
TAG="$REV-$(date +%Y%m%d%H%M%S)"
say "building thin image lemmata-relay:$TAG"
docker build -q -t "lemmata-relay:$TAG" .

# The server's compose file gets the exact tag written in (pinned, no `latest`), so a manual
# `docker compose up -d` or a token rotation on the server re-creates exactly this build.
RENDERED="$(mktemp)"
trap 'rm -f "$RENDERED"' EXIT
sed -E "s/\\$\\{RELAY_TAG:\\?[^}]*\\}/$TAG/" docker-compose.yml >"$RENDERED"
grep -q "image: lemmata-relay:$TAG\$" "$RENDERED" || die "could not pin the image tag in docker-compose.yml"

# ---------------------------------------------------------------- 3. ship
# the previous compose file is kept as docker-compose.yml.prev (rollback below, or by hand)
if [ "$DEPLOY_MODE" = local ]; then
  mkdir -p "$DEPLOY_DIR"
  [ -f "$DEPLOY_DIR/docker-compose.yml" ] && cp -p "$DEPLOY_DIR/docker-compose.yml" "$DEPLOY_DIR/docker-compose.yml.prev"
  cp "$RENDERED" "$DEPLOY_DIR/docker-compose.yml"
else
  say "shipping image to $DEPLOY_HOST (gzip over ssh, no registry)"
  docker save "lemmata-relay:$TAG" | gzip -1 | ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" 'gunzip | docker load' >/dev/null
  say "syncing docker-compose.yml (pinned to $TAG)"
  ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" "mkdir -p '$DEPLOY_DIR' && cd '$DEPLOY_DIR' && \
    { [ ! -f docker-compose.yml ] || cp -p docker-compose.yml docker-compose.yml.prev; }"
  scp -q "${SSH_OPTS[@]}" "$RENDERED" "$DEPLOY_HOST:$DEPLOY_DIR/docker-compose.yml"
fi

# ---------------------------------------------------------------- 4. preflight (nothing swapped yet)
remote "cd '$DEPLOY_DIR' && test -s .env" || die "$DEPLOY_DIR/.env is missing on the target (copy .env.example, fill in the tokens)"
remote "cd '$DEPLOY_DIR' && docker compose config -q" || {
  remote "cd '$DEPLOY_DIR' && [ -f docker-compose.yml.prev ] && cp -p docker-compose.yml.prev docker-compose.yml" || true
  die "docker-compose.yml does not validate on the target (previous file restored, nothing swapped)"
}
PREVIOUS="$(remote "docker inspect --format '{{.Config.Image}}' lemmata-relay 2>/dev/null || true" | tr -d '\r')"

# ---------------------------------------------------------------- 5. swap (the only moment that matters)
PROBE_LOG=""
PROBE_PID=""
SRV_LOG=""
SRV_PID=""
if [ "$MEASURE" = 1 ]; then
  PROBE_LOG="$(mktemp)"
  say "probing $PUBLIC_URL/api/v1/health every 100 ms during the swap (from here and from the server)"
  (
    while :; do
      # timestamp taken *before* the request, so a hanging probe cannot hide part of the outage
      t="$(date +%s.%N)"
      out="$(curl -s ${CURL_OPTS:-} -o /dev/null -m 2 -w '%{http_code} %{time_total}' "$PUBLIC_URL/api/v1/health" || true)"
      printf '%s %s\n' "$t" "${out:-000 2}"
      sleep 0.1
    done
  ) >"$PROBE_LOG" 2>/dev/null &
  PROBE_PID=$!
  # The same probe on the server, still through Traefik and TLS but without this machine's uplink:
  # a slow or lossy laptop connection otherwise reads as outage. Timestamps are the server's clock
  # (only gaps are computed). The remote loop dies with the ssh session (SIGPIPE) or after 180 s.
  if [ "$DEPLOY_MODE" != local ]; then
    SRV_LOG="$(mktemp)"
    ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" "URL='$PUBLIC_URL/api/v1/health' bash -s" >"$SRV_LOG" 2>/dev/null <<'PROBE' &
end=$(( $(date +%s) + 180 ))
while [ "$(date +%s)" -lt "$end" ]; do
  t="$(date +%s.%N)"
  out="$(curl -s -o /dev/null -m 2 -w '%{http_code} %{time_total}' "$URL" || true)"
  printf '%s %s\n' "$t" "${out:-000 2}" || exit 0
  sleep 0.1
done
PROBE
    SRV_PID=$!
  fi
  sleep 1   # a second of baseline
fi

say "swapping container: docker compose up -d --no-deps --force-recreate relay"
SWAP_START="$(date +%s.%N)"
remote "cd '$DEPLOY_DIR' && docker compose up -d --no-deps --force-recreate relay" >/dev/null

# ---------------------------------------------------------------- 6. verify
say "waiting for the container healthcheck"
healthy=0
for _ in $(seq 1 120); do
  state="$(remote "docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' lemmata-relay" | tr -d '\r')"
  [ "$state" = healthy ] && { healthy=1; break; }
  sleep 0.25
done
SWAP_END="$(date +%s.%N)"

if [ "$healthy" != 1 ]; then
  [ -n "$PROBE_PID" ] && kill "$PROBE_PID" 2>/dev/null || true
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
  remote "docker logs --tail 40 lemmata-relay" || true
  if [ -n "$PREVIOUS" ] && [ "$PREVIOUS" != "lemmata-relay:$TAG" ]; then
    say "new container is not healthy: rolling back to $PREVIOUS (docker-compose.yml.prev)"
    # RELAY_TAG covers a .prev from before tags were pinned into the file
    remote "cd '$DEPLOY_DIR' && cp -p docker-compose.yml.prev docker-compose.yml && RELAY_TAG='${PREVIOUS#lemmata-relay:}' docker compose up -d --no-deps --force-recreate relay" >/dev/null || true
  fi
  die "deploy failed: container did not become healthy"
fi

if [ "${SKIP_PUBLIC_CHECK:-0}" != 1 ]; then
  say "checking $PUBLIC_URL"
  ok=0
  for _ in $(seq 1 40); do
    code="$(curl -s ${CURL_OPTS:-} -o /dev/null -m 3 -w '%{http_code}' "$PUBLIC_URL/api/v1/health" || true)"
    [ "$code" = 200 ] && { ok=1; break; }
    sleep 0.25
  done
  [ "$ok" = 1 ] || die "container is healthy but $PUBLIC_URL/api/v1/health did not answer 200 (Traefik labels / network / cert?)"
fi

# ---------------------------------------------------------------- 7. measure
RESULT=0
# outage LOG -> "seconds failed total slow max_latency": first failed probe until the first success
# after it (probe interval ~0.1 s); slow = probes slower than 0.5 s, a sign of a noisy network path
outage() {
  awk '
    { t=$1; ok=($2==200); n++; lat=$3+0; if (lat > 0.5) s++; if (lat > mx) mx = lat
      if (!ok) { f++; if (!open) { start=t; open=1 } }
      else if (open) { gap += t-start; open=0 } }
    END { if (open) gap += t-start; printf "%.2f %d %d %d %.2f\n", gap, f, n, s, mx }' "$1"
}
if [ "$MEASURE" = 1 ]; then
  sleep 2
  kill "$PROBE_PID" 2>/dev/null || true
  wait "$PROBE_PID" 2>/dev/null || true
  [ -n "$SRV_PID" ] && { kill "$SRV_PID" 2>/dev/null || true; wait "$SRV_PID" 2>/dev/null || true; }
  read -r DOWN FAILS TOTAL SLOW MAXLAT < <(outage "$PROBE_LOG")
  say "swap command to healthy: $(awk -v a="$SWAP_START" -v b="$SWAP_END" 'BEGIN{printf "%.2f", b-a}')s"
  say "outage seen from here:        ${DOWN}s (${FAILS} failed of ${TOTAL} probes; ${SLOW} slower than 0.5 s, max ${MAXLAT}s)"
  GATE="$DOWN"
  if [ -n "$SRV_LOG" ] && [ -s "$SRV_LOG" ]; then
    read -r SDOWN SFAILS STOTAL SSLOW SMAXLAT < <(outage "$SRV_LOG")
    say "outage seen from the server:  ${SDOWN}s (${SFAILS} failed of ${STOTAL} probes; ${SSLOW} slower than 0.5 s, max ${SMAXLAT}s)"
    # the server-side number is the service's own outage; the local one adds this machine's network
    GATE="$SDOWN"
    [ "$SLOW" -gt 0 ] && echo "note: $SLOW local probes were slow, so the local figure includes network latency" >&2
  fi
  awk -v d="$GATE" -v m="$MAX_DOWNTIME_S" 'BEGIN{exit !(d+0 <= m+0)}' || { echo "outage ${GATE}s exceeds ${MAX_DOWNTIME_S}s" >&2; RESULT=1; }
  rm -f "$PROBE_LOG" "$SRV_LOG"
fi

# ---------------------------------------------------------------- 8. tidy
# keep the three newest tags by build time (tag names start with the git hash, so sorting them by
# name is NOT chronological); the running image and the rollback target are always among them
remote "docker images lemmata-relay --format '{{.CreatedAt}}|{{.Tag}}' | grep -v '|latest\$' | sort -r | tail -n +4 | cut -d'|' -f2 | xargs -r -I{} docker rmi 'lemmata-relay:{}' >/dev/null 2>&1 || true"

say "deployed lemmata-relay:$TAG"
exit "$RESULT"
