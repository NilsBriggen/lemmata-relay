# lemmata-relay

Opt-in companion service for [Lemmata](../lemmata): **crash relay with auto-symbolication** and
**zero-knowledge "Share for Review"**, plus an admin dashboard and a privacy page.
One static Rust binary (axum + SQLite/WAL), UI and PDF.js embedded. Spec: [`SPEC.md`](SPEC.md).

| Route | What |
| --- | --- |
| `POST /api/v1/crashes` | path-scrubbed crash report in, `{crash_id}` out (rate limited, 256 KB cap) |
| `POST /api/v1/admin/symbols` | CI uploads debug symbols (`SYMBOLS_TOKEN`) |
| `POST/GET/PUT/DELETE /api/v1/shares…` | encrypted PDF shares and comments, see [`docs/CRYPTO.md`](docs/CRYPTO.md) |
| `GET /s/{id}#k=…` | browser review viewer (PDF.js, WebCrypto, pinned encrypted comments, Present mode with ink) |
| `GET /admin` | dashboard: Crashes (by group or by version, filter by version / OS / status) · Symbols · Shares · Health & backups (`ADMIN_TOKEN`) |
| `GET /privacy` | plain-language Swiss FADP + GDPR notice |
| `GET /api/v1/health` | status, uptime, disk usage, janitor status |

## Run it

```fish
set -x ADMIN_TOKEN (openssl rand -base64 36 | tr -d '/+=')
set -x SYMBOLS_TOKEN (openssl rand -base64 36 | tr -d '/+=')
set -x DATA_DIR /tmp/relay-data BIND 127.0.0.1:8080
cargo run
```

Open <http://127.0.0.1:8080/admin> (any user name, `ADMIN_TOKEN` as password).
Without `ADMIN_TOKEN` the dashboard and admin API stay closed.

### Configuration (environment)

| Variable | Default | |
| --- | --- | --- |
| `BIND` | `0.0.0.0:8080` | listen address |
| `DATA_DIR` | `/data` | `db.sqlite`, `blobs/`, `symbols/` |
| `ADMIN_TOKEN` | – | ≥ 16 chars. Bearer, or HTTP Basic password |
| `SYMBOLS_TOKEN` | – | ≥ 16 chars. Bearer for symbol upload only |
| `DISK_CAP_BYTES` | 5 GiB | blobs + symbols + database; uploads past it get `507` |
| `MAX_SYMBOL_BYTES` | 256 MiB | per symbol upload |
| `TRUST_PROXY` | `false` | use the rightmost `X-Forwarded-For` entry for rate limits (set behind Traefik) |
| `PRIVACY_CONTACT` | – | contact shown on `/privacy` (e-mail or text) |
| `JANITOR_INTERVAL_SECS` | 3600 | |
| `RATE_{CRASH,SHARE,COMMENT}_{BURST,PER_HOUR}` | 5/30, 10/60, 30/300 | per-IP token buckets, in memory only |

Hard limits: crash report 256 KB, share 25 MB, comment 8 KB, 500 comments per share, crash reports kept 90 days
(max 50 stored reports per crash group; the group counter keeps counting), shares live 1/7/14/30 days.

## Crash relay

```json
POST /api/v1/crashes
{ "version": "4.6.0", "os": "windows", "arch": "x86_64", "target": "x86_64-pc-windows-msvc",
  "panic_location": "src/render.rs:41:9", "message": "index out of bounds: …",
  "backtrace": "   0: 0x1a2b3c\n   1: lemmata::main\n             at src/main.rs:10:5\n",
  "app_log_tail": "…", "image_base": "0x7ff600000000" }
→ 201 {"crash_id": "…", "group_id": "…", "symbolicated": true}
```

* `version` and `target` select the symbols (`[A-Za-z0-9._+-]`, ≤ 64 chars). `image_base` is optional.
* **Backtrace**: what `std::backtrace::Backtrace` prints. Frames that are bare addresses (`N: 0xADDR`,
  `N: 0xADDR - <unknown>`, `N: module+0xOFFSET`) are looked up; named frames are left untouched. Addresses are
  image-relative offsets (RVA / ELF vaddr), or absolute with `image_base` set, which is subtracted first.
* Server-side defence in depth: home directories (`/home/x`, `/Users/x`, `C:\Users\x`) are replaced by `~`.
* **Grouping**: fingerprint = hash(`file:line` of `panic_location` without column, last 3 path components, + first
  message line with numbers/addresses blanked). Independent of version and of symbolication, so a crash stays in its
  group when symbols arrive late. Groups have a status `new` / `triaged` / `fixed` (admin dashboard).
* Reports that arrive before their symbols are **re-symbolicated automatically** when the symbols are uploaded.

### Uploading symbols from CI

```sh
curl -fsS -X POST \
  -H "Authorization: Bearer $SYMBOLS_TOKEN" --data-binary @lemmata.pdb \
  "https://relay.lemmata.briggen.dev/api/v1/admin/symbols?version=$VERSION&target=x86_64-pc-windows-msvc&name=lemmata.pdb"
```

Accepts PDB, DWARF ELF (`.debug`/`.so`), Mach-O/dSYM, optionally gzip-compressed. Converted on
upload and stored **only** as a compact `/data/symbols/{version}/{target}/{name}.symcache` index;
the raw debug file is never written to disk. Several files per release (exe + dlls) are fine; they
are tried in name order.

**Retention (janitor, hourly + at startup):** symbols are kept for the newest **5 stable** and the
newest **2 pre-release** (`-beta.N`, `-rc.N`, …) versions, ordered by semver. Older versions lose
their rows and their directory. Non-semver version strings are never pruned automatically. The
same sweep removes legacy raw `.orig` files (pre-v4.9.0), interrupted `.tmp` writes and indexes
without a row (both after a 10-minute grace). Already-symbolicated crash reports keep their names.

## Deployment (no Rust on the server, ever)

```
laptop: scripts/build-release.sh   rust:1-bookworm container → dist/lemmata-relay (glibc 2.36, incremental)
        docker build               thin image: distroless/cc + the binary (a few seconds)
        docker save | ssh docker load
server: docker compose up -d --no-deps --force-recreate relay     ← the only moment of downtime
```

```fish
scripts/deploy.sh --measure      # builds, ships, swaps, verifies /api/v1/health, reports the real outage
```

Server prerequisites (once): Docker + compose plugin, a running Traefik on an external docker network,
and `/opt/lemmata-relay/.env` created from [`.env.example`](.env.example) (`chmod 600`). The compose file's Traefik
network / entrypoint / cert resolver names are env-overridable. Rollback: `deploy.sh` re-creates the previous
image automatically if the new container does not turn healthy; older tags are kept (newest 3).
The container is read-only, non-root, capability-free, has a self-probing healthcheck (`lemmata-relay --healthcheck`,
no curl in the image) and one volume, `lemmata-relay-data` → `/data`.

**Downtime, measured** (rehearsal: local Traefik v3.6 + this compose file, `deploy.sh --measure`, 100 ms probes through
Traefik): with Traefik's default `providersThrottleDuration` (2 s) the outage per swap was **1.1 s, 2.3 s, 2.3 s**; with
`--providers.providersThrottleDuration=200ms` on Traefik it was **0 s, 0.8 s, 0 s**. Where the time goes: `docker stop` ≈ 0.4 s
(SIGTERM handled), create+start ≈ 0.5 s, container healthy ≈ 0.4 s later, then Traefik's throttled config reload. So the
one server-side tweak worth making is that Traefik flag; it is not required to stay under 3 s but removes the jitter.
A cold first start (no previous container) took 3.6 s until the first 200.

Backups: see [Operations](#operations-on-the-server) below.
Shares are ephemeral by design and never backed up.

## Operations on the server

Everything lives in [`ops/`](ops/) and is installed (idempotently) with:

```fish
scripts/install-ops.sh        # ops/ -> /opt/lemmata-relay/ops, /etc/cron.d/lemmata-relay, /etc/logrotate.d/lemmata-relay
```

It touches nothing else on the server. Log: `/var/log/lemmata-relay-ops.log` (weekly rotation, 8 kept).
Alerts go to the server's existing ntfy topic (copied once into `/opt/lemmata-relay/ops/ops.env`, 0600) and, for the
backup jobs, to the healthchecks.io helper `hc-ping` (slugs `lemmata-relay-backup`, `lemmata-relay-restore-test`).

### Container hardening (docker-compose.yml)

| | |
| --- | --- |
| user | `65532:65532` (distroless `nonroot`), no capabilities, `no-new-privileges` |
| filesystem | `read_only: true`, no tmpfs: the `lemmata-relay-data` volume at `/data` is the only writable path |
| limits | `cpus: 1.0`, `mem_limit: 512m` (+ `memswap_limit: 512m`, i.e. no swap), `pids_limit: 256` |
| image | tag pinned: `deploy.sh` writes the exact tag into the server's compose file (no `latest`); base images pinned by digest in the `Dockerfile`; watchtower disabled for the container (the image has no registry) |
| logs | `json-file`, `max-size: 5m`, `max-file: 3` (15 MB max) |

### Backups and restore

| When (UTC) | What |
| --- | --- |
| daily 01:30 | `ops/relay-backup.sh`: online-safe `sqlite3 .backup` of `db.sqlite` + `rsync` of `symbols/` to `/var/backups/lemmata-relay/<stamp>/` |
| Sunday 01:45 | `ops/relay-restore-test.sh`: restores the newest backup into a temp dir and boots the deployed image on it |

* The copy is made while the relay runs (SQLite backup API, no downtime). **Shares and comments are deleted from the copy
  and VACUUMed out**: they are promised to be hard-deleted on expiry. A backup holds crash reports, crash groups, symbol
  metadata and the symbol files. `symbols/` is hard-linked against the previous backup, so unchanged files cost nothing.
* Each backup has a `MANIFEST` (row counts, source image) and `SHA256SUMS`, is integrity-checked before it is kept, and only
  appears under its final name once complete.
* Retention: 14 days, but the newest 3 are always kept (`BACKUP_KEEP_DAYS`, `BACKUP_KEEP_MIN`).
* The restore test checks the checksums, `integrity_check`, `foreign_key_check`, row counts against the manifest, that
  every symbols row has its files, then starts the deployed image on the copy (`--network none`, read-only, non-root)
  and waits for its healthcheck. It never touches live data. Run it by hand any time:
  `ssh root@89.149.215.17 /opt/lemmata-relay/ops/relay-restore-test.sh [<backup dir>]`.
* Backups sit on the same disk as the relay. They are **not** in the server's nightly restic run (that script is
  shared and was left alone); add `/var/backups/lemmata-relay` there for an off-site copy.

**Restoring for real** (stops the relay; open review links are gone afterwards, as shares are not backed up):

```fish
ssh root@89.149.215.17 /opt/lemmata-relay/ops/relay-restore.sh /var/backups/lemmata-relay/<stamp> --yes
```

It verifies the backup first, moves the current data aside to `/var/backups/lemmata-relay/pre-restore-<stamp>/`
(nothing is deleted), swaps in the restored tree, starts the relay and waits for healthy, and puts the old data back if the
relay does not come up.

### Monitoring

`ops/relay-monitor.sh`, every 5 minutes:

* **uptime**: `GET https://relay.lemmata.briggen.dev/api/v1/health` must be `200` with `status: ok`, and the container's own
  healthcheck must be `healthy`. `degraded` (disk cap ≥ 90 %, janitor failing) also alerts. Two red runs in a row are needed,
  so a deploy's ~2 s swap never pages anyone.
* **disk**: alert when the filesystem holding the volume or the backups is at **≥ 80 %** (`DISK_ALERT_PERCENT`).
* Alerts fire on state changes only (red, then recovered), with a reminder every 6 h while still red.

### Health & backups in `/admin`

The backup, restore-test and monitor scripts each leave a small status file in the relay's volume,
`/data/ops-status/{backup,restore-test,monitor}.json` (root-owned, 0644, no secrets and no user data: timestamps,
ok/error, backup stamp, size, row counts, host disk %). The relay only reads them. The **Health & backups** tab
(`GET /admin/api/health`, admin only; the public `/api/v1/health` is unchanged) shows each job as `ok`, `failed`
(last run failed), `stale` (last success older than 26 h for the backup, 8 days for the restore test, 15 min for the
monitor) or `unknown` (never reported), next to service/disk/janitor status and the limits the instance enforces.

Crash admin API: `GET /admin/api/crashes?status=&version=&os=` (a group matches when one of its kept reports does;
`matched_reports` counts them) and `GET /admin/api/crashes/versions?status=&os=` (reports, groups and group statuses per
app version, newest release first, plus the values for the filter dropdowns). Same endpoints under `/api/v1/admin/`.

### Rotating `ADMIN_TOKEN` / `SYMBOLS_TOKEN`

Both live only in `/opt/lemmata-relay/.env` (root, 0600). There is no grace period: the old token stops working when the
container is re-created (~2 s blip, like a deploy).

```fish
ssh root@89.149.215.17 /opt/lemmata-relay/ops/rotate-token.sh ADMIN_TOKEN     # or SYMBOLS_TOKEN
```

The script keeps a 0600 copy of the old file (`.env.bak-<stamp>`), writes a fresh 40-character token without printing it,
re-creates the container from the pinned compose file and waits for healthy. Then:

1. Read the new value (`ssh root@89.149.215.17 "sed -n 's/^ADMIN_TOKEN=//p' /opt/lemmata-relay/.env"`) and update its users:
   * `ADMIN_TOKEN`: your password manager / the browser's saved Basic-auth login for `/admin`.
   * `SYMBOLS_TOKEN`: the CI secret Lemmata's release pipeline uses for symbol uploads. Rotate it between releases, or
     the next symbol upload fails with `401` until the secret is updated.
2. Check: `/admin` gives `401` with the old token and `200` with the new one.
3. Delete the backup: `ssh root@89.149.215.17 'rm /opt/lemmata-relay/.env.bak-*'`.

Rotate both right away if a token may have leaked (shell history, logs, screen share), and at least once a year.

By hand, without the script: edit `.env` on the server, then
`cd /opt/lemmata-relay && docker compose up -d --no-deps --force-recreate relay`. A plain `restart` does **not** re-read
`.env`.

## Development

```fish
cargo test                                   # unit + integration (real SQLite, real files, in-process router)
cargo clippy --all-targets -- -D warnings
scripts/share_client.py create some.pdf      # reference client; prints a review link for a local relay
tests/fixtures/build.sh                      # rebuild the DWARF fixture used for symbolication tests
node --test tests/js                         # ink model, PDF coordinate mapping, undo (needs Node ≥ 18; optional)
```

Layout: `src/{app,auth,config,db,ratelimit}.rs` plumbing · `crashes.rs`, `symbols.rs`, `trace.rs` crash relay ·
`shares.rs` shares/comments · `admin.rs` dashboard API · `janitor.rs`, `health.rs` · `ui.rs` + `assets/` embedded front end.

Browser-verified: viewer decrypts and renders a pdflatex PDF encrypted by the Python reference client (with and without
password), posts a comment that the reference client decrypts, shows the *new draft* banner after a `PUT`, and marks
older-revision comments after reload.

## Presenter mode (browser)

The viewer's **Present** button opens a fullscreen, one-slide-at-a-time view for lecture halls and touchscreens:

- Navigate with ← → / PageUp / PageDown / Space, swipe, or tap (left 30 % = back, the rest = forward); `Esc` leaves.
- Floating toolbar with 56 px touch targets: **Pointer · Pen · Marker · Eraser**, six colours plus a custom picker,
  three widths, **Undo** (also `Ctrl+Z`), **Clear** (this slide, undoable), fold-away and top/bottom placement.
  Shortcuts: `P` pen, `H` marker, `E` eraser, `N` pointer.
- Ink is a `<canvas>` overlay driven by Pointer Events: mouse, finger, or stylus with pressure-sensitive width
  (the stylus eraser end erases). Once a stylus has been seen, fingers only swipe, so a resting palm does not draw.
  The eraser removes whole strokes. The screen is kept awake while presenting where the browser allows it.
- **Export PDF with drawings** (toolbar or header) bakes the strokes as vector paths onto the already-decrypted PDF bytes
  with the vendored [`pdf-lib`](assets/vendor/PDFLIB-LICENSE.txt) (MIT, loaded on first export) and saves
  `slides-annotated.pdf`. It runs entirely in the tab: the export code issues no request except fetching `pdf-lib.min.js`
  from this same origin, so the zero-knowledge guarantee is unchanged. Page rotation and crop boxes are respected.
- Drawings live in memory only; the tab asks before closing or reloading while unexported ink exists.

Ink code: `assets/ink.js` (model, geometry, undo), `present.js` (UI + pointer input), `export.js` (pdf-lib).

## License

[AGPL-3.0-only](LICENSE). Vendored third-party code keeps its own licence: PDF.js (Apache-2.0,
[`assets/vendor/PDFJS-LICENSE.txt`](assets/vendor/PDFJS-LICENSE.txt)) and pdf-lib (MIT,
[`assets/vendor/PDFLIB-LICENSE.txt`](assets/vendor/PDFLIB-LICENSE.txt)).

