# `lemmata-relay` — Technical & Product Specification

**Status:** Draft for CEO sign-off  
**Repo:** `~/Documents/projects/lemmata-relay`  
**Production Host:** `https://relay.lemmata.briggen.dev` (Docker + Traefik on `hostingby.design`)  
**Principle:** Lemmata remains 100% local-first and offline-first. Every relay feature is strictly opt-in, off by default, and self-hostable via a configurable relay URL in Lemmata Preferences.

---

## 1. Scope & Goals

Two strictly optional companion services in one small self-hosted binary + an admin dashboard + a public privacy page:

1. **Opt-In Crash Relay + Auto-Symbolication:** Receive path-scrubbed crash reports from Lemmata, symbolicate raw addresses against release debug symbols uploaded by CI, group crashes, and surface them in `/admin`.
2. **Zero-Knowledge "Share for Review":** One-click encrypted PDF sharing with browser-based PDF.js annotation, one-click in-place draft refresh (same link, bumped revision, reset expiry), and one-click sync of reviewer annotations back into Lemmata's Comments panel.
3. **Admin Dashboard (`/admin`):** Manage crashes, symbols, active shares (metadata only), and disk/janitor health.
4. **Privacy Page (`/privacy`):** Plain-language Swiss FADP / GDPR-aligned disclosure linked directly from Lemmata's onboarding, Share, and Crash dialogs.

**Explicit Non-Goals:** User accounts, real-time multiplayer editing, server-side LaTeX compilation, AI API key proxying, analytics/telemetry/cookies.

---

## 2. Stack & Deployment

- **Backend:** Rust (`axum`, `tokio`, `rusqlite` / `sqlx` with SQLite in WAL mode, `symbolic` for PDB/DWARF symbolication).
- **Frontend:** Static HTML/CSS/JS embedded into the binary (`rust-embed` or `include_dir`) — PDF.js for `/s/{share_id}`, minimal HTMX/vanilla UI for `/admin` and `/privacy`.
- **Storage Layout (single persistent Docker volume `/data`):**
  - `/data/db.sqlite` — metadata, crash reports, encrypted comments, symbol index.
  - `/data/blobs/{share_id}.enc` — encrypted PDF ciphertext blobs.
  - `/data/symbols/{version}/{target}/` — stripped debug symbols (`.pdb`, `.dSYM`, `.debug`).
- **Deployment:** Single multi-stage `Dockerfile` + `docker-compose.yml` with Traefik labels (`relay.lemmata.briggen.dev`), automatic Let's Encrypt TLS, and a hard disk-usage ceiling (default 5 GB, configurable via env).

---

## 3. Security & Post-Quantum Encryption Model

### 3.1 In Transit
- **TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`)** terminated at Traefik (Go `crypto/tls` supports `X25519MLKEM768` by default in modern Go) and `rustls` on the Lemmata client. Protects against harvest-now-decrypt-later on the wire.

### 3.2 At Rest & End-to-End (Zero-Knowledge Shared Drafts)
- **Symmetric cipher:** **AES-256-GCM** with a random 256-bit key `K` generated locally by Lemmata per share (128-bit post-quantum security against Grover's algorithm; no asymmetric key exchange vulnerable to Shor's algorithm).
- **URL fragment transport:** Share URLs have the form:
  `https://relay.lemmata.briggen.dev/s/{share_id}#k={base64url(K)}`
  Browsers never transmit `#...` fragments to the server, so `lemmata-relay` never sees `K` and cannot decrypt PDFs or reviewer comments.
- **Optional reviewer password:** If set by the author, Lemmata derives `K_eff = HKDF-SHA256(K, PBKDF2-HMAC-SHA256(password, salt, 600_000))` (WebCrypto-compatible so reviewers need zero browser plugins). Salt is stored in share metadata; server still never sees `K` or `password`.
- **Owner authentication:** Each share returns a random 256-bit `owner_token` (stored hashed via SHA-256 in SQLite). Required in `Authorization: Bearer <owner_token>` for updating (`PUT`) or revoking (`DELETE`) a share.

### 3.3 Abuse & Privacy Guardrails
- Per-IP token-bucket rate limits on crash submissions, share creation/updates, and comment posting.
- Hard payload limits: max PDF blob **25 MB**, max crash report **256 KB**, max comment **8 KB**, max comments per share **500**.
- **Hourly janitor:** Hard-deletes expired shares (blob + SQLite rows) and crash reports older than **90 days**. No soft deletes, no IP logging beyond in-memory rate-limit windows.

---

## 4. API Design

### 4.1 Crash Relay
- `POST /api/v1/crashes` — Public (rate-limited). Accepts JSON `{ version, os, arch, target, panic_location, message, backtrace, app_log_tail? }`. Auto-symbolicates against matching `{version}/{target}` symbols if present, computes a grouping fingerprint, stores in SQLite, returns `{ crash_id }`.
- `POST /api/v1/admin/symbols` — CI-authenticated (`Authorization: Bearer $SYMBOLS_TOKEN`). Uploads compressed symbol archive for `(version, target)`.

### 4.2 Share for Review
- `POST /api/v1/shares` — Public (rate-limited). Uploads encrypted PDF (`application/octet-stream`) + headers/metadata (`ttl_days`: 1 | 7 | 14 | 30, `password_salt?`, `nonce`). Returns `{ share_id, owner_token, revision: 1, expires_at }`.
- `GET /s/{share_id}` — Serves the PDF.js review viewer HTML (includes browser **Presenter mode**: fullscreen slides, Pointer-Events ink, 100% client-side "Export PDF with drawings" via vendored pdf-lib; no extra API surface).
- `GET /api/v1/shares/{share_id}/blob` — Streams the encrypted PDF + `{ revision, expires_at, password_salt? }` headers.
- `PUT /api/v1/shares/{share_id}` — Owner-authenticated (`owner_token`). **In-place refresh:** replaces encrypted PDF blob (encrypted with the *same* `K`), increments `revision`, and optionally resets `expires_at` (`ttl_days`). Link `#k=...` stays identical.
- `DELETE /api/v1/shares/{share_id}` — Owner-authenticated (`owner_token`). Immediately hard-deletes blob + all comments.
- `POST /api/v1/shares/{share_id}/comments` — Public (rate-limited). Posts `{ comment_id, revision, nonce, ciphertext }` where ciphertext encrypts `{ author, page, x, y, quote?, body, created_at }`.
- `GET /api/v1/shares/{share_id}/comments?since={cursor}` — Returns encrypted comments for Lemmata to decrypt locally and import.

### 4.3 Admin & Public Pages
- `GET /admin` — Protected by `ADMIN_TOKEN` (HTTP Basic / Bearer or Traefik ForwardAuth). Tabs: **Crashes** (grouped, symbolicated stack traces, status `new`/`triaged`/`fixed`, delete), **Symbols** (list/delete by release), **Shares** (metadata-only: `share_id`, size, revision, comment count, expiry, force-revoke), **Health** (disk usage, janitor last run).
- `GET /privacy` — Public static privacy policy page (Swiss FADP + GDPR aligned).

---

## 5. Lemmata Client UI & UX Plan

### 5.1 One-Time Privacy-First Opt-In Onboarding
- Shown **once** on fresh install or upgrade to the release introducing relay support (tracked via a `relay_onboarding_seen` flag in `Settings`).
- Compact, calm modal card:
  - Headline: *"Optional cloud tools — built so we can't see your work."*
  - Plain-language bullets: Off by default · Zero-knowledge AES-256-GCM encryption (keys stay in your link, never on the server) · No accounts, no tracking, auto-expiring shares · Self-hostable.
  - Two independent toggles (both **off** by default):
    - `[ ]` Enable "Share for review" links
    - `[ ]` Ask before sending crash reports
  - Link to `https://relay.lemmata.briggen.dev/privacy` + **"Save"** / **"Keep everything offline"** buttons.

### 5.2 Share for Review UI (Workspace Toolbar + Popover)
- **Toolbar button:** "Share" icon next to PDF preview / Export (hidden or muted when disabled in Preferences).
- **Create Share Dialog:**
  - Expiry selector: `1 day` / `7 days` / `14 days (default)` / `30 days`.
  - Optional password field.
  - Primary CTA: **"Encrypt & create link"** → shows progress → copies link to clipboard with a clear note: *"Anyone with this link can view & comment. The decryption key is inside the link — we cannot recover it."*
- **Active Share Popover** (when the current project has an active share):
  - Shows status (`Revision 2 · Expires in 12 days · 4 comments`).
  - **Copy link** button.
  - **Update shared copy** (one-click re-encrypt & upload of latest compiled PDF, keeps same link, resets expiry timer).
  - **Sync comments** button (pulls & decrypts new reviewer comments into Lemmata's Comments panel, mapped via SyncTeX to `.tex` lines where possible, tagged with `rev N` if from an earlier revision).
  - **Revoke link** (red button with confirmation → immediate hard delete).

### 5.3 Crash Report Opt-In Dialog
- Enhances `@ferris`'s `v4.6.0` crash dialog: adds **"Send crash report"** alongside the local log folder path, plus an expandable **"Inspect exact payload"** preview showing the path-scrubbed text before anything is transmitted.

### 5.4 Preferences → Relay / Privacy Section
- Master toggles for Share for Review & Crash Reporting.
- **Relay URL** field (defaults to `https://relay.lemmata.briggen.dev`, editable for self-hosters).
- Direct link to `/privacy`.

---

## 6. Phased Rollout

- **Phase 1 — `lemmata-relay` Core + Crash Relay + Admin + Privacy:**
  - Scaffold Rust/Axum/SQLite repo, `/privacy`, `/admin`, `POST /api/v1/crashes`, symbol upload + `symbolic` auto-symbolication, janitor, `Dockerfile` + `docker-compose.yml` (Traefik).
  - Wire CI symbol upload in `lemmata/.github/workflows/release.yml` + opt-in "Send report" button in Lemmata.
- **Phase 2 — Share for Review (E2EE + In-Place Refresh + Browser PDF.js Viewer):**
  - `POST/PUT/DELETE /api/v1/shares`, encrypted comments endpoints, browser PDF.js viewer with WebCrypto AES-256-GCM decryption & pinned comments + "New draft available" banner on revision bump.
  - Lemmata Share dialog, Active Share popover (Update / Sync / Revoke), Comments-panel SyncTeX import, and the one-time privacy-first opt-in onboarding modal.
