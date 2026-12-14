// Review viewer. Reads the key from the URL fragment, decrypts the PDF and all comments in this
// browser with WebCrypto, and talks to the server in ciphertext only. See docs/CRYPTO.md.
import * as pdfjsLib from '/static/pdf.min.mjs';
import { createInkStore, paintStroke } from './ink.js';
import { createPresenter } from './present.js';
import { bakeInk, downloadBytes } from './export.js';

pdfjsLib.GlobalWorkerOptions.workerSrc = '/static/pdf.worker.min.mjs';

const KDF_INFO = 'lemmata-relay/v1/share-key';
const PBKDF2_ROUNDS = 600000;
const POLL_MS = 10000;
const MAX_PLAINTEXT = 8192 - 16; // server limit on comment ciphertext, minus the GCM tag

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();

// ------------------------------------------------------------------ helpers
function b64urlDecode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64urlEncode(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function show(...ids) {
  for (const id of ['msg', 'gate', 'viewer']) $(id).classList.toggle('hidden', !ids.includes(id));
}
function fail(title, text) {
  $('msg-title').textContent = title;
  $('msg-text').textContent = text;
  show('msg');
}
function h(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text != null) el.textContent = text;
  return el;
}

// ------------------------------------------------------------------ crypto
async function deriveShareKey(kBytes, saltB64, password) {
  if (!saltB64) {
    return crypto.subtle.importKey('raw', kBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }
  const pw = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const stretched = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: b64urlDecode(saltB64), iterations: PBKDF2_ROUNDS, hash: 'SHA-256' }, pw, 256);
  const ikm = await crypto.subtle.importKey('raw', kBytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: stretched, info: enc.encode(KDF_INFO) },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const seal = (key, nonce, bytes) => crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, bytes);
const open = (key, nonce, bytes) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, bytes);

// ------------------------------------------------------------------ state
const shareId = location.pathname.split('/').filter(Boolean)[1] || '';
const state = {
  key: null,
  revision: 0,
  cursor: 0,
  comments: new Map(), // comment_id -> {seq, revision, data}
  pageEls: [],
  inkEls: [],
  plain: null, // decrypted PDF bytes, kept in memory for the annotated export
  exporting: false,
  numPages: 0,
  pdf: null,
  draft: null, // {page, x, y}
  activeId: null,
  gone: false,
};

async function getJSON(path) {
  const res = await fetch(path, { cache: 'no-store' });
  if (!res.ok) { const e = new Error('HTTP ' + res.status); e.status = res.status; throw e; }
  return res.json();
}

// ------------------------------------------------------------------ boot
async function boot() {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(shareId)) return fail('Not found', 'This link is not valid.');
  const k = new URLSearchParams(location.hash.slice(1)).get('k');
  if (!k) return fail('Key missing', 'This link has lost the part after “#”, which holds the decryption key. Ask the author for the complete link.');
  let kBytes;
  try { kBytes = b64urlDecode(k); } catch (_) { kBytes = null; }
  if (!kBytes || kBytes.length !== 32) return fail('Key invalid', 'The key in this link is damaged. Ask the author for the complete link.');
  if (!window.crypto || !crypto.subtle) return fail('Browser not supported', 'This page needs WebCrypto, which requires HTTPS and a current browser.');

  let meta;
  try { meta = await getJSON('/api/v1/shares/' + shareId); } catch (e) {
    return e.status === 404
      ? fail('Link expired', 'This draft has expired or the author revoked the link.')
      : fail('Could not load', 'The relay is not reachable right now. Please try again.');
  }

  if (!meta.password_salt) return openWith(await deriveShareKey(kBytes, null, null));
  show('gate');
  $('gate-pass').focus();
  $('gate-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    $('gate-err').textContent = '';
    const btn = ev.submitter; if (btn) btn.disabled = true;
    try {
      const key = await deriveShareKey(kBytes, meta.password_salt, $('gate-pass').value);
      await openWith(key, true);
    } finally { if (btn) btn.disabled = false; }
  });
}

async function openWith(key, fromGate) {
  let res;
  try { res = await fetch('/api/v1/shares/' + shareId + '/blob', { cache: 'no-store' }); } catch (_) {
    return fail('Could not load', 'The relay is not reachable right now. Please try again.');
  }
  if (res.status === 404) return fail('Link expired', 'This draft has expired or the author revoked the link.');
  if (!res.ok) return fail('Could not load', 'Unexpected answer from the relay (' + res.status + ').');
  const nonce = b64urlDecode(res.headers.get('x-nonce') || '');
  const revision = Number(res.headers.get('x-revision')) || 1;
  const cipher = await res.arrayBuffer();
  let plain;
  try { plain = new Uint8Array(await open(key, nonce, cipher)); } catch (_) {
    if (fromGate) { $('gate-err').textContent = 'Wrong password, or the link is damaged.'; return; }
    return fail('Cannot decrypt', 'The key in this link does not match the file. Ask the author for the complete link.');
  }
  state.key = key;
  state.revision = revision;
  state.plain = plain;
  try {
    // pdf.js takes ownership of the buffer it is given, so hand it a copy and keep ours for export
    state.pdf = await pdfjsLib.getDocument({ data: plain.slice(), isEvalSupported: false }).promise;
  } catch (_) {
    return fail('Cannot display', 'The decrypted file is not a PDF this viewer can open.');
  }
  state.numPages = state.pdf.numPages;
  show('viewer');
  $('meta').textContent = 'revision ' + revision + ' · ' + state.numPages + ' page' + (state.numPages === 1 ? '' : 's');
  try { $('author').value = localStorage.getItem('lemmata-relay-author') || ''; } catch (_) { /* storage blocked */ }
  await buildPages();
  $('present-btn').disabled = false;
  await pollComments();
  setInterval(() => { if (!document.hidden && !state.gone) pollComments(); }, POLL_MS);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) pollComments(); });
}

// ------------------------------------------------------------------ pages
let observer = null;
let builtWidth = 0;

async function buildPages() {
  const container = $('pages');
  const width = Math.max(280, Math.min(920, container.clientWidth - 32));
  builtWidth = container.clientWidth;
  if (observer) observer.disconnect();
  container.replaceChildren();
  state.pageEls = [];
  state.inkEls = [];
  observer = new IntersectionObserver((entries) => {
    for (const e of entries) if (e.isIntersecting) { observer.unobserve(e.target); renderPage(e.target); }
  }, { root: container, rootMargin: '800px 0px' });

  for (let n = 1; n <= state.numPages; n++) {
    const page = await state.pdf.getPage(n);
    const vp = page.getViewport({ scale: 1 });
    const el = h('div', 'page');
    el.style.width = width + 'px';
    el.style.height = Math.round((vp.height * width) / vp.width) + 'px';
    el.dataset.page = String(n);
    el.addEventListener('click', onPageClick);
    const ro = h('canvas', 'ink-ro');
    ro.setAttribute('aria-hidden', 'true');
    el.append(ro);
    container.append(el);
    state.pageEls.push(el);
    state.inkEls.push(ro);
    paintOverlay(n);
    observer.observe(el);
  }
  renderPins();
}

// ------------------------------------------------------------------ ink (drawn in Present mode)
const ink = createInkStore();

// Read-only copy of the ink on the scrolling page view, so drawings stay visible after leaving Present.
function paintOverlay(n) {
  const el = state.pageEls[n - 1];
  const cv = state.inkEls[n - 1];
  if (!el || !cv) return;
  const w = parseFloat(el.style.width);
  const hgt = parseFloat(el.style.height);
  const dpr = window.devicePixelRatio || 1;
  cv.width = Math.floor(w * dpr);
  cv.height = Math.floor(hgt * dpr);
  const ctx = cv.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  for (const s of ink.strokes(n)) paintStroke(ctx, s, w, hgt);
}

function refreshExportButton() {
  $('export-btn').disabled = ink.count() === 0 || state.exporting;
}
ink.onChange((n) => { paintOverlay(n); refreshExportButton(); });

let toastTimer = 0;
function toast(msg, ms = 4000) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), ms);
}

// Bakes the strokes into the PDF in this tab and saves it locally. Nothing is sent to the relay.
async function exportAnnotated() {
  if (!state.plain || !ink.count() || state.exporting) return;
  state.exporting = true;
  refreshExportButton();
  try {
    downloadBytes(await bakeInk(state.plain, state.pdf, ink), 'slides-annotated.pdf');
  } finally {
    state.exporting = false;
    refreshExportButton();
  }
}
$('export-btn').addEventListener('click', async () => {
  toast('Building your PDF in this browser…', 60000);
  try { await exportAnnotated(); toast('Saved slides-annotated.pdf'); } catch (e) {
    console.error(e);
    toast('Could not export this PDF: ' + (e && e.message ? e.message : 'unknown error'), 8000);
  }
});

const presenter = createPresenter({
  getPdf: () => state.pdf,
  store: ink,
  onExport: exportAnnotated,
  onExit: (page) => {
    const el = state.pageEls[page - 1];
    if (el) $('pages').scrollTo({ top: el.offsetTop - 16 });
  },
});
$('present-btn').addEventListener('click', () => {
  // start from the page that is currently at the top of the scrolling view
  const top = $('pages').scrollTop;
  const idx = state.pageEls.findIndex((el) => el.offsetTop + el.offsetHeight > top + 40);
  presenter.enter(idx < 0 ? 1 : idx + 1);
});
// unsaved drawings live only in this tab: ask before it closes or reloads
window.addEventListener('beforeunload', (ev) => {
  if (ink.count() > 0) { ev.preventDefault(); ev.returnValue = ''; }
});

async function renderPage(el) {
  const n = Number(el.dataset.page);
  const page = await state.pdf.getPage(n);
  const cssWidth = parseFloat(el.style.width);
  const base = page.getViewport({ scale: 1 });
  const dpr = window.devicePixelRatio || 1;
  const vp = page.getViewport({ scale: (cssWidth / base.width) * dpr });
  const canvas = document.createElement('canvas');
  canvas.width = Math.floor(vp.width);
  canvas.height = Math.floor(vp.height);
  const ctx = canvas.getContext('2d');
  await page.render({ canvasContext: ctx, canvas, viewport: vp }).promise;
  el.prepend(canvas);
}

let resizeTimer = null;
window.addEventListener('resize', () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    if (state.pdf && Math.abs($('pages').clientWidth - builtWidth) > 40) buildPages();
  }, 250);
});

// ------------------------------------------------------------------ pins & list
function sortedComments() {
  return [...state.comments.entries()].sort((a, b) => a[1].seq - b[1].seq);
}

function renderPins() {
  for (const el of state.pageEls) el.querySelectorAll('.pin').forEach((p) => p.remove());
  sortedComments().forEach(([id, c], i) => {
    const el = state.pageEls[c.data.page - 1];
    if (!el) return;
    const pin = h('div', 'pin' + (c.revision < state.revision ? ' old' : '') + (id === state.activeId ? ' active' : ''));
    pin.append(h('span', null, String(i + 1)));
    pin.style.left = c.data.x * 100 + '%';
    pin.style.top = c.data.y * 100 + '%';
    pin.title = c.data.author + ': ' + c.data.body.slice(0, 80);
    pin.addEventListener('click', (ev) => { ev.stopPropagation(); focusComment(id, false); });
    el.append(pin);
  });
  if (state.draft) {
    const el = state.pageEls[state.draft.page - 1];
    if (el) {
      const pin = h('div', 'pin draft');
      pin.append(h('span', null, '+'));
      pin.style.left = state.draft.x * 100 + '%';
      pin.style.top = state.draft.y * 100 + '%';
      el.append(pin);
    }
  }
}

function renderList() {
  const list = $('list');
  const items = sortedComments();
  $('count').textContent = String(items.length);
  list.replaceChildren();
  if (!items.length) { list.append(h('p', 'muted', 'No comments yet. Click anywhere on a page to pin one.')); return; }
  items.forEach(([id, c], i) => {
    const card = h('div', 'cmt' + (id === state.activeId ? ' active' : ''));
    card.dataset.id = id;
    const meta = h('div', 'meta');
    meta.append(h('span', null, '#' + (i + 1) + ' · ' + c.data.author + ' · p. ' + c.data.page));
    meta.append(h('span', null, (c.revision < state.revision ? 'rev ' + c.revision + ' · ' : '') + new Date(c.data.created_at).toLocaleString()));
    card.append(meta, h('div', 'body', c.data.body));
    card.addEventListener('click', () => focusComment(id, true));
    list.append(card);
  });
}

function focusComment(id, scroll) {
  state.activeId = id;
  const c = state.comments.get(id);
  renderPins();
  renderList();
  if (scroll && c) {
    const el = state.pageEls[c.data.page - 1];
    if (el) $('pages').scrollTo({ top: el.offsetTop + c.data.y * el.offsetHeight - 120, behavior: 'smooth' });
  }
}

// ------------------------------------------------------------------ comments: read
function validComment(d) {
  return d && typeof d === 'object' && Number.isInteger(d.page) && d.page >= 1 && d.page <= state.numPages
    && typeof d.x === 'number' && d.x >= 0 && d.x <= 1 && typeof d.y === 'number' && d.y >= 0 && d.y <= 1
    && typeof d.body === 'string';
}

async function ingest(raw) {
  try {
    const data = JSON.parse(dec.decode(await open(state.key, b64urlDecode(raw.nonce), b64urlDecode(raw.ciphertext))));
    if (!validComment(data)) return false;
    data.author = typeof data.author === 'string' && data.author ? data.author.slice(0, 60) : 'Anonymous';
    data.created_at = Number(data.created_at) || raw.created_at * 1000;
    state.comments.set(raw.comment_id, { seq: raw.seq, revision: raw.revision, data });
    return true;
  } catch (_) {
    return false; // not encrypted with our key: ignore
  }
}

async function pollComments() {
  let res;
  try { res = await getJSON('/api/v1/shares/' + shareId + '/comments?since=' + state.cursor); } catch (e) {
    if (e.status === 404 && !state.gone) {
      state.gone = true;
      $('banner').firstElementChild.textContent = 'This draft has expired or was revoked by the author.';
      $('reload').classList.add('hidden');
      $('banner').classList.remove('hidden');
    }
    return;
  }
  let changed = false;
  for (const raw of res.comments) if (await ingest(raw)) changed = true;
  state.cursor = Math.max(state.cursor, res.next_cursor || 0);
  if (res.revision > state.revision) {
    $('banner').classList.remove('hidden');
  }
  if (changed) { renderPins(); renderList(); }
}
$('reload').addEventListener('click', () => location.reload());

// ------------------------------------------------------------------ comments: write
function onPageClick(ev) {
  if (ev.target.closest('.pin')) return;
  const el = ev.currentTarget;
  const r = el.getBoundingClientRect();
  state.draft = {
    page: Number(el.dataset.page),
    x: Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width)),
    y: Math.min(1, Math.max(0, (ev.clientY - r.top) / r.height)),
  };
  $('editor-title').textContent = 'New comment on page ' + state.draft.page;
  $('editor-err').textContent = '';
  $('editor').classList.remove('hidden');
  $('body').focus();
  renderPins();
}

function closeEditor() {
  state.draft = null;
  $('editor').classList.add('hidden');
  $('body').value = '';
  renderPins();
}
$('cancel').addEventListener('click', closeEditor);
document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && state.draft) closeEditor(); });
$('author').addEventListener('change', () => {
  try { localStorage.setItem('lemmata-relay-author', $('author').value.trim().slice(0, 60)); } catch (_) { /* storage blocked */ }
});

$('editor').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (!state.draft || state.gone) return;
  const body = $('body').value.trim();
  if (!body) return;
  const author = $('author').value.trim().slice(0, 60) || 'Anonymous';
  const plain = enc.encode(JSON.stringify({
    author, page: state.draft.page, x: state.draft.x, y: state.draft.y, body, created_at: Date.now(),
  }));
  const err = $('editor-err');
  if (plain.length > MAX_PLAINTEXT) { err.textContent = 'Comment is too long.'; return; }
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const commentId = b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
  $('post').disabled = true;
  try {
    const ct = new Uint8Array(await seal(state.key, nonce, plain));
    const res = await fetch('/api/v1/shares/' + shareId + '/comments', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ comment_id: commentId, revision: state.revision, nonce: b64urlEncode(nonce), ciphertext: b64urlEncode(ct) }),
    });
    if (res.status === 429) { err.textContent = 'Too many comments in a short time. Try again in a moment.'; return; }
    if (res.status === 409) { err.textContent = 'This draft has reached its comment limit.'; return; }
    if (res.status === 404) { err.textContent = 'This draft has expired or was revoked.'; return; }
    if (!res.ok) { err.textContent = 'Could not post (' + res.status + ').'; return; }
    closeEditor();
    await pollComments();
    focusComment(commentId, false);
  } catch (_) {
    err.textContent = 'Could not reach the relay.';
  } finally {
    $('post').disabled = false;
  }
});

boot().catch((e) => { console.error(e); fail('Something went wrong', 'The viewer hit an unexpected error.'); });
