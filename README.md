# lemmata-relay

Opt-in companion service for [Lemmata](../lemmata): **crash relay with auto-symbolication** and
**zero-knowledge "Share for Review"**, plus an admin dashboard and a privacy page.
One static Rust binary (axum + SQLite/WAL), UI and PDF.js embedded. Spec: [`SPEC.md`](SPEC.md).

| Route | What |
| --- | --- |
| `POST /api/v1/crashes` | path-scrubbed crash report in, `{crash_id}` out (rate limited, 256 KB cap) |
| `POST /api/v1/admin/symbols` | CI uploads debug symbols (`SYMBOLS_TOKEN`) |
| `POST/GET/PUT/DELETE /api/v1/shares…` | encrypted PDF shares and comments, see [`docs/CRYPTO.md`](docs/CRYPTO.md) |
| `GET /s/{id}#k=…` | browser review viewer (PDF.js, WebCrypto, pinned encrypted comments) |
| `GET /admin` | dashboard: Crashes · Symbols · Shares · Health (`ADMIN_TOKEN`) |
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

Accepts PDB, DWARF ELF (`.debug`/`.so`), Mach-O/dSYM, optionally gzip-compressed. Stored as
`/data/symbols/{version}/{target}/{name}.orig` plus a compact `.symcache` index used for lookups.
Several files per release (exe + dlls) are fine; they are tried in name order.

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

Backups: `/data/db.sqlite` (use `sqlite3 db.sqlite ".backup …"`) and `/data/symbols` are the only state worth keeping.
Shares are ephemeral by design.

## Development

```fish
cargo test                                   # unit + integration (real SQLite, real files, in-process router)
cargo clippy --all-targets -- -D warnings
scripts/share_client.py create some.pdf      # reference client; prints a review link for a local relay
tests/fixtures/build.sh                      # rebuild the DWARF fixture used for symbolication tests
```

Layout: `src/{app,auth,config,db,ratelimit}.rs` plumbing · `crashes.rs`, `symbols.rs`, `trace.rs` crash relay ·
`shares.rs` shares/comments · `admin.rs` dashboard API · `janitor.rs`, `health.rs` · `ui.rs` + `assets/` embedded front end.

Browser-verified: viewer decrypts and renders a pdflatex PDF encrypted by the Python reference client (with and without
password), posts a comment that the reference client decrypts, shows the *new draft* banner after a `PUT`, and marks
older-revision comments after reload.
