// Run with: node --test tests/js
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createInkStore, hexToRgb01, pdfMapper, quantizePressure, strokeHit, strokeRuns, widthMult,
} from '../../assets/ink.js';

const pen = (pts, w = 0.004) => ({ tool: 'pen', color: '#dc2626', w, pts });
const close = (a, b, eps = 1e-9) => assert.ok(Math.abs(a - b) < eps, `${a} != ${b}`);

test('pressure quantises to 0.1..1 and defaults to 0.5', () => {
  assert.equal(quantizePressure(0), 0.5);
  assert.equal(quantizePressure(undefined), 0.5);
  assert.equal(quantizePressure(0.04), 0.1);
  assert.equal(quantizePressure(0.73), 0.7);
  assert.equal(quantizePressure(3), 1);
  close(widthMult(0.5), 1);
});

test('constant pressure is one run; changing pressure splits runs that stay connected', () => {
  const flat = pen([[0, 0, 0.5], [0.1, 0, 0.5], [0.2, 0, 0.5]]);
  assert.equal(strokeRuns(flat).length, 1);
  assert.equal(strokeRuns(flat)[0].pts.length, 3);

  const varying = pen([[0, 0, 0.5], [0.1, 0, 0.5], [0.2, 0, 1], [0.3, 0, 1]]);
  const runs = strokeRuns(varying);
  assert.equal(runs.length, 2);
  assert.deepEqual(runs[0].pts, [[0, 0], [0.1, 0]]);
  assert.deepEqual(runs[1].pts[0], [0.1, 0]); // joint point shared
  assert.ok(runs[1].w > runs[0].w);
});

test('highlighter is always a single run, a single point is a dot', () => {
  const hl = { tool: 'hl', color: '#facc15', w: 0.024, pts: [[0, 0, 0.2], [0.1, 0, 0.9], [0.2, 0, 0.4]] };
  const runs = strokeRuns(hl);
  assert.equal(runs.length, 1);
  assert.equal(runs[0].w, 0.024);
  const dot = strokeRuns(pen([[0.5, 0.5, 0.5]]));
  assert.equal(dot.length, 1);
  assert.equal(dot[0].pts.length, 1);
  assert.deepEqual(strokeRuns(pen([])), []);
});

test('eraser hit-testing uses page units (aspect ratio) and the stroke width', () => {
  const s = pen([[0.2, 0.5, 0.5], [0.8, 0.5, 0.5]]);
  const aspect = 0.5625; // 16:9
  assert.ok(strokeHit(s, 0.5, 0.5, 0.01, aspect));
  assert.ok(strokeHit(s, 0.5, 0.5 + 0.01 / aspect, 0.01, aspect)); // 0.01 page-widths away vertically
  assert.ok(!strokeHit(s, 0.5, 0.5 + 0.1, 0.01, aspect));
  assert.ok(!strokeHit(s, 0.9, 0.5, 0.01, aspect)); // beyond the end
  assert.ok(strokeHit(pen([[0.3, 0.3, 0.5]]), 0.3, 0.3, 0.01, aspect)); // dot
});

test('pdfMapper maps page corners for every rotation (y flips for unrotated pages)', () => {
  const view = [10, 20, 110, 220]; // 100 x 200, offset crop box
  let m = pdfMapper(view, 0);
  assert.deepEqual(m.map(0, 0), [10, 220]); // top-left
  assert.deepEqual(m.map(1, 1), [110, 20]); // bottom-right
  assert.equal(m.width, 100);

  // 90 degrees clockwise: displayed width is the page height; the page's top-left lands top-right
  m = pdfMapper(view, 90);
  assert.equal(m.width, 200);
  assert.deepEqual(m.map(0, 0), [10, 20]); // display top-left = original bottom-left
  assert.deepEqual(m.map(1, 0), [10, 220]); // display top-right = original top-left
  assert.deepEqual(m.map(0, 1), [110, 20]);

  m = pdfMapper(view, 180);
  assert.equal(m.width, 100);
  assert.deepEqual(m.map(0, 0), [110, 20]); // display top-left = original bottom-right
  assert.deepEqual(m.map(1, 1), [10, 220]);

  m = pdfMapper(view, 270);
  assert.equal(m.width, 200);
  assert.deepEqual(m.map(0, 0), [110, 220]); // display top-left = original top-right
  assert.deepEqual(m.map(1, 0), [110, 20]);

  assert.deepEqual(pdfMapper(view, -90).map(0, 0), pdfMapper(view, 270).map(0, 0));
});

test('hexToRgb01', () => {
  assert.deepEqual(hexToRgb01('#ff0000'), [1, 0, 0]);
  assert.deepEqual(hexToRgb01('#000000'), [0, 0, 0]);
  assert.deepEqual(hexToRgb01('nope'), [0, 0, 0]);
});

test('store: add, undo, erase in one batch, clear, undo restores order', () => {
  const st = createInkStore();
  const a = pen([[0, 0, 0.5]]);
  const b = pen([[0.1, 0, 0.5]]);
  const c = pen([[0.2, 0, 0.5]]);
  const seen = [];
  st.onChange((n) => seen.push(n));
  st.add(1, a); st.add(1, b); st.add(2, c);
  assert.equal(st.count(), 3);
  assert.deepEqual(st.pagesWithInk(), [1, 2]);

  st.beginErase();
  st.erase(1, [a]);
  st.erase(1, [b]);
  st.endErase();
  assert.equal(st.strokes(1).length, 0);

  assert.equal(st.undo(), 1); // one undo restores the whole drag
  assert.deepEqual(st.strokes(1), [a, b]);

  st.clear(1);
  assert.equal(st.strokes(1).length, 0);
  assert.equal(st.undo(), 1);
  assert.deepEqual(st.strokes(1), [a, b]);

  assert.equal(st.undo(), 2); // the add of c
  assert.equal(st.strokes(2).length, 0);
  assert.equal(st.undo(), 1);
  assert.equal(st.undo(), 1);
  assert.equal(st.undo(), 0); // nothing left
  assert.equal(st.count(), 0);
  assert.equal(st.canUndo(), false);
  assert.ok(seen.length > 5);
});

test('store: separate erase gestures are separate undo steps', () => {
  const st = createInkStore();
  const a = pen([[0, 0, 0.5]]);
  const b = pen([[0.1, 0, 0.5]]);
  st.add(1, a); st.add(1, b);
  st.beginErase(); st.erase(1, [a]); st.endErase();
  st.beginErase(); st.erase(1, [b]); st.endErase();
  st.undo();
  assert.deepEqual(st.strokes(1), [b]);
  st.undo();
  assert.deepEqual(st.strokes(1), [a, b]);
});
