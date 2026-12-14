#!/usr/bin/env bash
# Build locally, ship a tiny image, swap the container. The VPS never compiles anything.
#
#   scripts/deploy.sh                 build + ship + swap + verify
#   scripts/deploy.sh --skip-build    reuse dist/lemmata-relay
#   scripts/deploy.sh --measure       also probe the public health URL every 100 ms during the swap
#                                     and report the real outage window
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
docker build -q -t "lemmata-relay:$TAG" -t lemmata-relay:latest .

# ---------------------------------------------------------------- 3. ship
if [ "$DEPLOY_MODE" = local ]; then
  mkdir -p "$DEPLOY_DIR"
  cp docker-compose.yml "$DEPLOY_DIR/docker-compose.yml"
else
  say "shipping image to $DEPLOY_HOST (gzip over ssh, no registry)"
  docker save "lemmata-relay:$TAG" | gzip -1 | ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" 'gunzip | docker load' >/dev/null
  say "syncing docker-compose.yml"
  ssh "${SSH_OPTS[@]}" "$DEPLOY_HOST" "mkdir -p '$DEPLOY_DIR'"
  scp -q "${SSH_OPTS[@]}" docker-compose.yml "$DEPLOY_HOST:$DEPLOY_DIR/docker-compose.yml"
fi

# ---------------------------------------------------------------- 4. preflight (nothing swapped yet)
remote "cd '$DEPLOY_DIR' && test -s .env" || die "$DEPLOY_DIR/.env is missing on the target (copy .env.example, fill in the tokens)"
remote "cd '$DEPLOY_DIR' && RELAY_TAG='$TAG' docker compose config -q" || die "docker-compose.yml does not validate on the target"
PREVIOUS="$(remote "docker inspect --format '{{.Config.Image}}' lemmata-relay 2>/dev/null || true" | tr -d '\r')"

# ---------------------------------------------------------------- 5. swap (the only moment that matters)
PROBE_LOG=""
PROBE_PID=""
if [ "$MEASURE" = 1 ]; then
  PROBE_LOG="$(mktemp)"
  say "probing $PUBLIC_URL/api/v1/health every 100 ms during the swap"
  (
    while :; do
      code="$(curl -s ${CURL_OPTS:-} -o /dev/null -m 2 -w '%{http_code}' "$PUBLIC_URL/api/v1/health" || true)"
      printf '%s %s\n' "$(date +%s.%N)" "${code:-000}"
      sleep 0.1
    done
  ) >"$PROBE_LOG" 2>/dev/null &
  PROBE_PID=$!
  sleep 1   # a second of baseline
fi

say "swapping container: docker compose up -d --no-deps --force-recreate relay"
SWAP_START="$(date +%s.%N)"
remote "cd '$DEPLOY_DIR' && RELAY_TAG='$TAG' docker compose up -d --no-deps --force-recreate relay" >/dev/null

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
  remote "docker logs --tail 40 lemmata-relay" || true
  if [ -n "$PREVIOUS" ] && [ "$PREVIOUS" != "lemmata-relay:$TAG" ]; then
    say "new container is not healthy: rolling back to $PREVIOUS"
    remote "cd '$DEPLOY_DIR' && RELAY_TAG='${PREVIOUS#lemmata-relay:}' docker compose up -d --no-deps --force-recreate relay" >/dev/null || true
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
if [ "$MEASURE" = 1 ]; then
  sleep 2
  kill "$PROBE_PID" 2>/dev/null || true
  wait "$PROBE_PID" 2>/dev/null || true
  # outage = first failed probe until the first success after it (probe interval ~0.1 s)
  read -r DOWN FAILS TOTAL < <(awk '
    { t=$1; ok=($2==200); n++
      if (!ok) { f++; if (!open) { start=t; open=1 } }
      else if (open) { gap += t-start; open=0 } }
    END { if (open) gap += t-start; printf "%.2f %d %d\n", gap, f, n }' "$PROBE_LOG")
  say "measured outage: ${DOWN}s (${FAILS} failed probes of ${TOTAL}); swap command to healthy: $(awk -v a="$SWAP_START" -v b="$SWAP_END" 'BEGIN{printf "%.2f", b-a}')s"
  awk -v d="$DOWN" -v m="$MAX_DOWNTIME_S" 'BEGIN{exit !(d+0 <= m+0)}' || { echo "outage exceeds ${MAX_DOWNTIME_S}s" >&2; RESULT=1; }
  rm -f "$PROBE_LOG"
fi

# ---------------------------------------------------------------- 8. tidy
# keep the three newest tags (plus whatever runs); old layers are tiny but not free
remote "docker images lemmata-relay --format '{{.Tag}}' | grep -v '^latest\$' | sort -r | tail -n +4 | xargs -r -I{} docker rmi 'lemmata-relay:{}' >/dev/null 2>&1 || true"

say "deployed lemmata-relay:$TAG"
exit "$RESULT"
