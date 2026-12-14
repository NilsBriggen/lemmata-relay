// Client-side annotated PDF export. The decrypted PDF bytes never leave this tab: pdf-lib (vendored,
// MIT, loaded on first use) appends the ink as vector content to each page and the result is handed
// to the browser as a local download. No request is made while exporting.
import { HL_ALPHA, hexToRgb01, pdfMapper, strokeRuns } from './ink.js';

let libPromise = null;
function loadPdfLib() {
  if (window.PDFLib) return Promise.resolve(window.PDFLib);
  if (!libPromise) {
    libPromise = new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = '/static/pdf-lib.min.js';
      s.onload = () => (window.PDFLib ? resolve(window.PDFLib) : reject(new Error('pdf-lib missing')));
      s.onerror = () => reject(new Error('pdf-lib could not be loaded'));
      document.head.append(s);
    });
    libPromise.catch(() => { libPromise = null; });
  }
  return libPromise;
}

/**
 * @param bytes  Uint8Array  the decrypted PDF
 * @param pdf    pdf.js document (for each page's view box and rotation)
 * @param store  ink store from ink.js
 * @returns Uint8Array  the annotated PDF
 */
export async function bakeInk(bytes, pdf, store) {
  const L = await loadPdfLib();
  const doc = await L.PDFDocument.load(bytes, { updateMetadata: false });
  const pages = doc.getPages();
  for (const n of store.pagesWithInk()) {
    const target = pages[n - 1];
    if (!target) continue;
    const jsPage = await pdf.getPage(n);
    const m = pdfMapper(jsPage.view, jsPage.rotate);
    const hlState = target.node.newExtGState('LemmataInk', doc.context.obj({ Type: 'ExtGState', CA: HL_ALPHA, ca: HL_ALPHA }));
    for (const s of store.strokes(n)) {
      const [r, g, b] = hexToRgb01(s.color);
      const ops = [L.pushGraphicsState()];
      if (s.tool === 'hl') ops.push(L.setGraphicsState(hlState));
      ops.push(L.setLineCap(L.LineCapStyle.Round), L.setLineJoin(L.LineJoinStyle.Round), L.setStrokingColor(L.rgb(r, g, b)));
      for (const run of strokeRuns(s)) {
        ops.push(L.setLineWidth(run.w * m.width));
        const pts = run.pts.map(([u, v]) => m.map(u, v));
        if (pts.length === 1) pts.push([pts[0][0] + 0.01, pts[0][1]]); // a dot: round cap on a tiny segment
        ops.push(L.moveTo(pts[0][0], pts[0][1]));
        for (let i = 1; i < pts.length; i++) ops.push(L.lineTo(pts[i][0], pts[i][1]));
        ops.push(L.stroke());
      }
      ops.push(L.popGraphicsState());
      target.pushOperators(...ops);
    }
  }
  return doc.save();
}

export function downloadBytes(bytes, filename) {
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/pdf' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
