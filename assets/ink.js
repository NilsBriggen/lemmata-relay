// Ink model shared by the presenter (canvas) and the PDF export. Pure functions only: no DOM,
// no imports, so `node --test tests/js` can exercise them.
//
// A stroke is { tool: 'pen' | 'hl', color: '#rrggbb', w: number, pts: [[x, y, p], ...] }
//   x, y  position on the page as a fraction of the page's width / height (0..1, y down)
//   w     base line width as a fraction of the page's width
//   p     pen pressure quantised to 0.1..1 (0.5 for mouse and finger: constant width)
// Because everything is page-relative, the same strokes render on any screen size and map
// straight onto PDF user space for the export.

export const HL_ALPHA = 0.35;
export const PEN_WIDTHS = [0.002, 0.004, 0.008]; // fraction of page width: S / M / L
export const HL_FACTOR = 6;

export function quantizePressure(p) {
  if (!(p > 0)) return 0.5;
  return Math.min(1, Math.max(0.1, Math.round(p * 10) / 10));
}

// Width multiplier for a pressure; p = 0.5 gives exactly 1.
export const widthMult = (p) => 0.35 + 1.3 * p;

/**
 * Break a stroke into runs of constant width. Each run is { w, pts: [[x, y], ...] } and consecutive
 * runs share their joint point, so the stroke stays connected. A stroke with one point is a dot
 * (a single run with one point). Highlighter strokes are always one run (one path, no alpha overlap).
 */
export function strokeRuns(s) {
  const n = s.pts.length;
  if (!n) return [];
  if (s.tool === 'hl' || n === 1) {
    const p0 = s.pts[0][2] ?? 0.5;
    return [{ w: s.tool === 'hl' ? s.w : s.w * widthMult(p0), pts: s.pts.map((p) => [p[0], p[1]]) }];
  }
  const runs = [];
  let cur = null;
  for (let i = 1; i < n; i++) {
    const w = Math.round(s.w * widthMult(s.pts[i][2] ?? 0.5) * 1e6) / 1e6;
    if (!cur || cur.w !== w) {
      cur = { w, pts: [[s.pts[i - 1][0], s.pts[i - 1][1]]] };
      runs.push(cur);
    }
    cur.pts.push([s.pts[i][0], s.pts[i][1]]);
  }
  return runs;
}

export function distToSegment(px, py, ax, ay, bx, by) {
  const dx = bx - ax;
  const dy = by - ay;
  const len2 = dx * dx + dy * dy;
  let t = len2 ? ((px - ax) * dx + (py - ay) * dy) / len2 : 0;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

/**
 * Does the eraser disc at (x, y) with radius r touch the stroke? All three are in "page width"
 * units; `aspect` = page height / page width converts the y axis into the same unit.
 */
export function strokeHit(s, x, y, r, aspect) {
  const reach = r + (s.tool === 'hl' ? s.w : s.w * widthMult(1)) / 2;
  const P = s.pts;
  if (P.length === 1) return Math.hypot(P[0][0] - x, (P[0][1] - y) * aspect) <= reach;
  for (let i = 1; i < P.length; i++) {
    if (distToSegment(x, y * aspect, P[i - 1][0], P[i - 1][1] * aspect, P[i][0], P[i][1] * aspect) <= reach) return true;
  }
  return false;
}

/**
 * Map page-relative coordinates (u, v from the top-left of the page as displayed) into PDF user
 * space. `view` is pdf.js' page.view [x0, y0, x1, y1] (crop box), `rotate` its page.rotate.
 * Returns { map(u, v) -> [x, y], width } where `width` is the displayed page width in user units
 * (multiply a stroke's `w` by it to get the line width in points).
 */
export function pdfMapper(view, rotate) {
  const [x0, y0, x1, y1] = view;
  const W = x1 - x0;
  const H = y1 - y0;
  switch ((((rotate || 0) % 360) + 360) % 360) {
    case 90:
      return { map: (u, v) => [x0 + v * W, y0 + u * H], width: H, height: W };
    case 180:
      return { map: (u, v) => [x0 + (1 - u) * W, y0 + v * H], width: W, height: H };
    case 270:
      return { map: (u, v) => [x0 + (1 - v) * W, y0 + (1 - u) * H], width: H, height: W };
    default:
      return { map: (u, v) => [x0 + u * W, y1 - v * H], width: W, height: H };
  }
}

export function hexToRgb01(hex) {
  const m = /^#?([0-9a-f]{6})$/i.exec(hex || '');
  const n = m ? parseInt(m[1], 16) : 0;
  return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255];
}

/** Paint one stroke onto a 2D context whose units are CSS pixels; W and H are the page size in px. */
export function paintStroke(ctx, s, W, H) {
  ctx.save();
  ctx.strokeStyle = s.color;
  ctx.fillStyle = s.color;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  if (s.tool === 'hl') ctx.globalAlpha = HL_ALPHA;
  for (const run of strokeRuns(s)) {
    if (run.pts.length === 1) {
      ctx.beginPath();
      ctx.arc(run.pts[0][0] * W, run.pts[0][1] * H, (run.w * W) / 2, 0, Math.PI * 2);
      ctx.fill();
      continue;
    }
    ctx.lineWidth = run.w * W;
    ctx.beginPath();
    ctx.moveTo(run.pts[0][0] * W, run.pts[0][1] * H);
    for (let i = 1; i < run.pts.length; i++) ctx.lineTo(run.pts[i][0] * W, run.pts[i][1] * H);
    ctx.stroke();
  }
  ctx.restore();
}

/** In-memory ink for the whole document with a global undo stack (add / erase / clear). */
export function createInkStore() {
  const pages = new Map(); // page number -> stroke[]
  const undoStack = [];
  const listeners = new Set();
  let batch = null; // open erase action while a drag is in progress
  const list = (n) => {
    if (!pages.has(n)) pages.set(n, []);
    return pages.get(n);
  };
  const emit = (n) => listeners.forEach((f) => f(n));
  const removeAt = (n, s) => {
    const arr = list(n);
    const i = arr.indexOf(s);
    if (i < 0) return null;
    arr.splice(i, 1);
    return { i, s };
  };
  return {
    strokes: (n) => pages.get(n) || [],
    count: () => [...pages.values()].reduce((a, b) => a + b.length, 0),
    pagesWithInk: () => [...pages.entries()].filter(([, v]) => v.length).map(([k]) => k).sort((a, b) => a - b),
    canUndo: () => undoStack.length > 0,
    onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); },
    add(n, s) {
      list(n).push(s);
      undoStack.push({ t: 'add', n, s });
      emit(n);
    },
    beginErase() { batch = null; this.erasing = true; },
    endErase() { batch = null; this.erasing = false; },
    erase(n, strokes) {
      const items = strokes.map((s) => removeAt(n, s)).filter(Boolean);
      if (!items.length) return;
      if (this.erasing && batch && batch.n === n) batch.items.push(...items);
      else {
        batch = { t: 'erase', n, items };
        undoStack.push(batch);
      }
      emit(n);
    },
    clear(n) {
      const arr = list(n);
      if (!arr.length) return;
      undoStack.push({ t: 'clear', n, items: arr.slice() });
      arr.length = 0;
      emit(n);
    },
    /** Undo the latest action; returns the page it touched, or 0 when there is nothing to undo. */
    undo() {
      const a = undoStack.pop();
      batch = null;
      if (!a) return 0;
      const arr = list(a.n);
      if (a.t === 'add') removeAt(a.n, a.s);
      else if (a.t === 'erase') for (let k = a.items.length - 1; k >= 0; k--) arr.splice(a.items[k].i, 0, a.items[k].s);
      else arr.push(...a.items);
      emit(a.n);
      return a.n;
    },
  };
}
