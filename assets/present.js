// Presenter mode: one slide at a time, fullscreen, with a touch-sized floating toolbar and a
// vector ink layer driven by Pointer Events (mouse, finger, stylus pressure). Everything here is
// local: ink lives in memory only (see ink.js) and is never sent anywhere.
import { HL_FACTOR, PEN_WIDTHS, paintStroke, quantizePressure, strokeHit } from './ink.js';

const COLORS = ['#111111', '#dc2626', '#2563eb', '#16a34a', '#f59e0b', '#ec4899'];
const SIZE_NAMES = ['S', 'M', 'L'];
const MIN_STEP_PX = 0.6; // drop points closer than this: keeps strokes light
const SWIPE_PX = 60;
const ERASER_PX = 16;

const $ = (id) => document.getElementById(id);

/**
 * @param opts.getPdf   () => pdf.js document
 * @param opts.store    ink store (ink.js)
 * @param opts.onExport () => Promise  runs the annotated-PDF export
 * @param opts.onExit   (page) => void  called when the presenter closes
 */
export function createPresenter({ getPdf, store, onExport, onExit }) {
  const root = $('present');
  const stage = $('stage');
  const inkCanvas = $('ink');
  const ictx = inkCanvas.getContext('2d');
  const toolbar = $('ptoolbar');

  const S = {
    active: false,
    fs: false,
    page: 1,
    tool: 'nav',
    colors: { pen: '#dc2626', hl: '#facc15' },
    size: 1,
    penSeen: false,
    css: { w: 0, h: 0 },
    dpr: 1,
    pageCanvas: null,
    renderTask: null,
    renderToken: 0,
    pointer: null,
    wake: null,
    toastTimer: 0,
  };

  // ---------------------------------------------------------------- toolbar
  const swatchBox = $('t-colors');
  const customLabel = swatchBox.querySelector('.custom');
  for (const c of COLORS) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'swatch';
    b.dataset.color = c;
    b.style.background = c;
    b.setAttribute('aria-label', 'Colour ' + c);
    b.addEventListener('click', () => setColor(c));
    swatchBox.insertBefore(b, customLabel);
  }
  $('t-color').addEventListener('input', (ev) => setColor(ev.target.value));
  for (const b of $('t-tools').querySelectorAll('button')) b.addEventListener('click', () => setTool(b.dataset.tool));
  $('t-prev').addEventListener('click', () => go(S.page - 1));
  $('t-next').addEventListener('click', () => go(S.page + 1));
  $('t-undo').addEventListener('click', undo);
  $('t-clear').addEventListener('click', () => store.clear(S.page));
  $('t-size').addEventListener('click', () => { S.size = (S.size + 1) % PEN_WIDTHS.length; syncToolbar(); });
  $('t-exit').addEventListener('click', () => exit());
  $('t-export').addEventListener('click', () => runExport());
  $('t-move').addEventListener('click', () => toolbar.classList.toggle('top'));
  $('t-fold').addEventListener('click', () => {
    const folded = toolbar.classList.toggle('folded');
    $('t-fold').setAttribute('aria-expanded', String(!folded));
    $('t-fold').textContent = folded ? '⌃' : '⌄';
    $('t-fold').setAttribute('aria-label', folded ? 'Show toolbar' : 'Hide toolbar');
  });

  function setTool(t) {
    S.tool = t;
    inkCanvas.classList.toggle('nav', t === 'nav');
    inkCanvas.classList.toggle('erase', t === 'erase');
    syncToolbar();
  }
  function setColor(c) {
    if (S.tool !== 'pen' && S.tool !== 'hl') setTool('pen');
    S.colors[S.tool] = c;
    syncToolbar();
  }
  function currentColor(tool) { return S.colors[tool] || S.colors.pen; }
  function syncToolbar() {
    for (const b of $('t-tools').querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.tool === S.tool));
    const col = currentColor(S.tool).toLowerCase();
    for (const b of swatchBox.querySelectorAll('button.swatch')) b.setAttribute('aria-pressed', String(b.dataset.color === col));
    $('t-color').value = col;
    $('t-size').textContent = 'Size ' + SIZE_NAMES[S.size];
    $('t-page').textContent = S.page + ' / ' + getPdf().numPages;
    $('t-prev').disabled = S.page <= 1;
    $('t-next').disabled = S.page >= getPdf().numPages;
    $('t-undo').disabled = !store.canUndo();
    $('t-clear').disabled = !store.strokes(S.page).length;
    $('t-export').disabled = store.count() === 0;
  }

  function toast(msg, ms = 3500) {
    const el = $('p-toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(S.toastTimer);
    S.toastTimer = setTimeout(() => el.classList.add('hidden'), ms);
  }

  async function runExport() {
    const b = $('t-export');
    b.disabled = true;
    toast('Building your PDF in this browser…', 60000);
    try {
      await onExport();
      toast('Saved slides-annotated.pdf');
    } catch (e) {
      console.error(e);
      toast('Could not export: ' + (e && e.message ? e.message : 'unknown error'), 6000);
    } finally {
      syncToolbar();
    }
  }

  // ---------------------------------------------------------------- pages
  function go(n) {
    const total = getPdf().numPages;
    n = Math.max(1, Math.min(total, n));
    if (n === S.page && S.pageCanvas) return;
    S.page = n;
    show();
  }

  async function show() {
    const pdf = getPdf();
    const token = ++S.renderToken;
    if (S.renderTask) { try { S.renderTask.cancel(); } catch (_) { /* already done */ } }
    syncToolbar();
    const page = await pdf.getPage(S.page);
    if (token !== S.renderToken) return;
    const base = page.getViewport({ scale: 1 });
    const fit = Math.min(root.clientWidth / base.width, root.clientHeight / base.height);
    const w = Math.max(1, Math.floor(base.width * fit));
    const h = Math.max(1, Math.floor(base.height * fit));
    S.dpr = Math.min(window.devicePixelRatio || 1, 3);
    S.css = { w, h };
    stage.style.width = w + 'px';
    stage.style.height = h + 'px';
    inkCanvas.width = Math.floor(w * S.dpr);
    inkCanvas.height = Math.floor(h * S.dpr);
    paintInk();

    const canvas = document.createElement('canvas');
    canvas.className = 'slide';
    canvas.width = Math.floor(w * S.dpr);
    canvas.height = Math.floor(h * S.dpr);
    const vp = page.getViewport({ scale: (w / base.width) * S.dpr });
    const task = page.render({ canvasContext: canvas.getContext('2d'), canvas, viewport: vp });
    S.renderTask = task;
    try { await task.promise; } catch (_) { return; /* cancelled by a newer navigation */ }
    if (token !== S.renderToken) return;
    if (S.pageCanvas) S.pageCanvas.remove();
    stage.prepend(canvas);
    S.pageCanvas = canvas;
    // pre-warm pdf.js' page cache for the next slide
    if (S.page < pdf.numPages) pdf.getPage(S.page + 1).catch(() => {});
  }

  function paintInk() {
    const { w, h } = S.css;
    ictx.setTransform(1, 0, 0, 1, 0, 0);
    ictx.clearRect(0, 0, inkCanvas.width, inkCanvas.height);
    ictx.setTransform(S.dpr, 0, 0, S.dpr, 0, 0);
    for (const s of store.strokes(S.page)) paintStroke(ictx, s, w, h);
  }

  store.onChange((n) => {
    if (!S.active) return;
    if (n === S.page) paintInk();
    syncToolbar();
  });

  function undo() {
    const n = store.undo();
    if (n && n !== S.page) go(n);
  }

  // ---------------------------------------------------------------- pointer input
  const norm = (ev) => {
    const r = inkCanvas.getBoundingClientRect();
    return [Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width)), Math.min(1, Math.max(0, (ev.clientY - r.top) / r.height))];
  };

  inkCanvas.addEventListener('contextmenu', (ev) => ev.preventDefault());

  inkCanvas.addEventListener('pointerdown', (ev) => {
    if (S.pointer) return; // one pointer at a time: extra fingers and palms are ignored
    if (ev.pointerType === 'mouse' && ev.button !== 0 && ev.button !== 5) return;
    if (ev.pointerType === 'pen') S.penSeen = true;
    let tool = S.tool;
    if (ev.pointerType === 'pen' && (ev.button === 5 || (ev.buttons & 32))) tool = 'erase'; // stylus eraser end
    // once a stylus has been seen, fingers only navigate (palm rejection)
    const navOnly = tool === 'nav' || (ev.pointerType === 'touch' && S.penSeen);
    const [x, y] = norm(ev);
    S.pointer = {
      id: ev.pointerId, kind: navOnly ? 'nav' : tool === 'erase' ? 'erase' : 'draw',
      tapOk: tool === 'nav', x0: ev.clientX, y0: ev.clientY, t0: ev.timeStamp, stroke: null, last: [x, y],
    };
    try { inkCanvas.setPointerCapture(ev.pointerId); } catch (_) { /* pointer already gone */ }
    ev.preventDefault();
    if (S.pointer.kind === 'draw') {
      const base = PEN_WIDTHS[S.size];
      S.pointer.stroke = {
        tool, color: currentColor(tool),
        w: tool === 'hl' ? base * HL_FACTOR : base,
        pts: [[x, y, pressureOf(ev)]],
      };
      livePaint(true);
    } else if (S.pointer.kind === 'erase') {
      store.beginErase();
      eraseAt(x, y);
    }
  });

  const pressureOf = (ev) => (ev.pointerType === 'pen' && ev.pressure > 0 ? quantizePressure(ev.pressure) : 0.5);

  function livePaint(first) {
    const st = S.pointer && S.pointer.stroke;
    if (!st) return;
    const { w, h } = S.css;
    if (st.tool === 'hl' || first || st.pts.length < 2) {
      // highlighter is one translucent path: repaint everything so segments never double up
      paintInk();
      paintStroke(ictx, st, w, h);
    } else {
      const n = st.pts.length;
      paintStroke(ictx, { ...st, pts: st.pts.slice(n - 2) }, w, h);
    }
  }

  function eraseAt(x, y) {
    const { w, h } = S.css;
    const r = ERASER_PX / w;
    const hits = store.strokes(S.page).filter((s) => strokeHit(s, x, y, r, h / w));
    if (hits.length) store.erase(S.page, hits);
  }

  inkCanvas.addEventListener('pointermove', (ev) => {
    const p = S.pointer;
    if (!p || p.id !== ev.pointerId) return;
    ev.preventDefault();
    const events = (ev.getCoalescedEvents && ev.getCoalescedEvents()) || [];
    if (!events.length) events.push(ev);
    const { w, h } = S.css;
    for (const e of events) {
      const [x, y] = norm(e);
      if (p.kind === 'draw') {
        const last = p.stroke.pts[p.stroke.pts.length - 1];
        if (Math.hypot((x - last[0]) * w, (y - last[1]) * h) < MIN_STEP_PX) continue;
        p.stroke.pts.push([x, y, pressureOf(e)]);
        livePaint(false);
      } else if (p.kind === 'erase') {
        eraseAt(x, y);
      }
      p.last = [x, y];
    }
  });

  function finish(ev, cancelled) {
    const p = S.pointer;
    if (!p || p.id !== ev.pointerId) return;
    S.pointer = null;
    if (p.kind === 'draw') {
      if (cancelled) paintInk();
      else store.add(S.page, p.stroke);
    } else if (p.kind === 'erase') {
      store.endErase();
    } else if (!cancelled) {
      const dx = ev.clientX - p.x0;
      const dy = ev.clientY - p.y0;
      if (Math.abs(dx) > SWIPE_PX && Math.abs(dx) > 1.5 * Math.abs(dy)) go(S.page + (dx < 0 ? 1 : -1));
      else if (p.tapOk && Math.hypot(dx, dy) < 14 && ev.timeStamp - p.t0 < 600) {
        const r = inkCanvas.getBoundingClientRect();
        go(S.page + ((ev.clientX - r.left) / r.width < 0.3 ? -1 : 1));
      }
    }
  }
  inkCanvas.addEventListener('pointerup', (ev) => finish(ev, false));
  inkCanvas.addEventListener('pointercancel', (ev) => finish(ev, true));

  // ---------------------------------------------------------------- keyboard
  function onKey(ev) {
    if (!S.active || ev.altKey || ev.metaKey) return;
    if (ev.target && /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.tagName) && ev.target.type !== 'color') return;
    const k = ev.key;
    if (ev.ctrlKey) {
      if (k === 'z' || k === 'Z') { undo(); ev.preventDefault(); }
      return;
    }
    if (['ArrowRight', 'ArrowDown', 'PageDown'].includes(k)) go(S.page + 1);
    else if (['ArrowLeft', 'ArrowUp', 'PageUp', 'Backspace'].includes(k)) go(S.page - 1);
    else if (k === ' ' || k === 'Enter') {
      if (ev.target && ev.target.tagName === 'BUTTON') return; // let the focused button act
      go(S.page + (ev.shiftKey ? -1 : 1));
    } else if (k === 'Home') go(1);
    else if (k === 'End') go(getPdf().numPages);
    else if (k === 'Escape') exit();
    else if (k === 'p') setTool('pen');
    else if (k === 'h') setTool('hl');
    else if (k === 'e') setTool('erase');
    else if (k === 'n') setTool('nav');
    else return;
    ev.preventDefault();
  }
  document.addEventListener('keydown', onKey);

  let resizeTimer = 0;
  window.addEventListener('resize', () => {
    if (!S.active) return;
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(show, 150);
  });
  document.addEventListener('fullscreenchange', () => {
    if (S.active && S.fs && !document.fullscreenElement) exit(true);
  });
  document.addEventListener('visibilitychange', () => {
    if (S.active && !document.hidden) requestWake();
  });

  async function requestWake() {
    try {
      if (navigator.wakeLock && !S.wake) {
        S.wake = await navigator.wakeLock.request('screen');
        S.wake.addEventListener('release', () => { S.wake = null; });
      }
    } catch (_) { /* not allowed or unsupported: the screen may dim, nothing else */ }
  }

  // ---------------------------------------------------------------- enter / exit
  async function enter(startPage) {
    if (S.active) return;
    S.active = true;
    S.page = Math.max(1, Math.min(getPdf().numPages, startPage || 1));
    S.pageCanvas = null;
    root.classList.remove('hidden');
    root.focus({ preventScroll: true });
    setTool(S.tool);
    try {
      if (root.requestFullscreen) { await root.requestFullscreen({ navigationUI: 'hide' }); S.fs = true; }
    } catch (_) { S.fs = false; /* e.g. iPhone Safari: the overlay already fills the window */ }
    requestWake();
    await show();
  }

  function exit(fromFullscreenExit) {
    if (!S.active) return;
    S.active = false;
    S.renderToken++;
    if (S.renderTask) { try { S.renderTask.cancel(); } catch (_) { /* done */ } }
    S.pointer = null;
    root.classList.add('hidden');
    if (S.pageCanvas) { S.pageCanvas.remove(); S.pageCanvas = null; }
    if (S.fs && !fromFullscreenExit && document.fullscreenElement) document.exitFullscreen().catch(() => {});
    S.fs = false;
    if (S.wake) { S.wake.release().catch(() => {}); S.wake = null; }
    onExit(S.page);
  }

  return { enter, exit, isActive: () => S.active };
}
