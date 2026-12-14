'use strict';
// Admin dashboard. All dynamic text goes through textContent (the `h` helper), never innerHTML.
(() => {
  const API = '/admin/api';
  const view = document.getElementById('view');
  const statusEl = document.getElementById('status');
  let currentTab = 'crashes';

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (v === true) el.setAttribute(k, '');
      else if (v !== false && v != null) el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  async function api(method, path, body) {
    const opts = { method, headers: { 'X-Relay-Admin': '1' }, credentials: 'same-origin' };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(API + path, opts);
    if (res.status === 401) { location.reload(); throw new Error('unauthorized'); }
    if (!res.ok) {
      let msg = res.statusText;
      try { msg = (await res.json()).error || msg; } catch (_) { /* not JSON */ }
      throw new Error(res.status + ' ' + msg);
    }
    return res.status === 204 ? null : res.json();
  }

  const fmtTime = (s) => (s ? new Date(s * 1000).toLocaleString() : '–');
  function fmtBytes(n) {
    if (n < 1024) return n + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(n < 10 ? 2 : 1) + ' ' + u[i];
  }
  function fmtDuration(s) {
    const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return (d ? d + 'd ' : '') + (hh || d ? hh + 'h ' : '') + m + 'm';
  }
  function fmtRemaining(ts) {
    const left = ts - Date.now() / 1000;
    if (left <= 0) return 'expired';
    return 'in ' + fmtDuration(left);
  }
  function fail(e) { statusEl.textContent = ''; view.replaceChildren(h('p', { class: 'err' }, 'Error: ' + e.message)); }
  function flash(msg) { statusEl.textContent = msg; setTimeout(() => { if (statusEl.textContent === msg) statusEl.textContent = ''; }, 4000); }

  // ---------------------------------------------------------------- crashes
  let crashFilter = '';
  async function crashesList() {
    const data = await api('GET', '/crashes' + (crashFilter ? '?status=' + crashFilter : ''));
    const filter = h('select', { onchange: (e) => { crashFilter = e.target.value; render(); } },
      ['', 'new', 'triaged', 'fixed'].map((s) => h('option', { value: s, selected: s === crashFilter }, s || 'all statuses')));
    const rows = data.groups.map((g) => h('tr', { class: 'click', onclick: () => crashDetail(g.id) },
      h('td', {}, h('span', { class: 'badge ' + g.status }, g.status)),
      h('td', {}, h('strong', {}, g.title), h('div', { class: 'muted mono' }, g.panic_location || '')),
      h('td', {}, String(g.count)),
      h('td', {}, g.last_version),
      h('td', {}, g.symbolicated ? 'yes' : h('span', { class: 'muted' }, 'no')),
      h('td', {}, fmtTime(g.last_seen))));
    view.replaceChildren(
      h('div', { class: 'row' }, h('strong', {}, data.total + ' crash group' + (data.total === 1 ? '' : 's')), filter),
      data.groups.length
        ? h('table', { class: 'grid' },
            h('thead', {}, h('tr', {}, ['Status', 'Crash', 'Reports', 'Last version', 'Symbolicated', 'Last seen'].map((t) => h('th', {}, t)))),
            h('tbody', {}, rows))
        : h('p', { class: 'muted' }, 'No crash reports. 🎉'));
  }

  async function crashDetail(id) {
    const data = await api('GET', '/crashes/' + encodeURIComponent(id));
    const g = data.group;
    const statusSel = h('select', {
      onchange: async (e) => { await api('PATCH', '/crashes/' + g.id, { status: e.target.value }); flash('Status updated'); },
    }, ['new', 'triaged', 'fixed'].map((s) => h('option', { value: s, selected: s === g.status }, s)));
    const del = h('button', { class: 'danger', onclick: async () => {
      if (!confirm('Delete this crash group and all its reports?')) return;
      await api('DELETE', '/crashes/' + g.id); flash('Deleted'); render();
    } }, 'Delete group');
    const cards = data.reports.map((r) => h('div', { class: 'card' },
      h('div', { class: 'row' },
        h('strong', {}, 'Report ' + r.id),
        h('span', { class: 'muted' }, fmtTime(r.received_at) + ' · v' + r.version + ' · ' + r.os + '/' + r.arch + ' · ' + r.target),
        h('span', { class: 'badge' }, r.symbolicated ? 'symbolicated' : 'raw'),
        h('button', { class: 'danger', onclick: async () => {
          if (!confirm('Delete this report?')) return;
          await api('DELETE', '/crashes/' + g.id + '/reports/' + r.id); flash('Deleted'); crashDetail(g.id).catch(fail);
        } }, 'Delete')),
      h('p', {}, r.message || '(no message)'),
      r.panic_location ? h('p', { class: 'mono muted' }, r.panic_location) : null,
      h('h3', {}, 'Stack trace'),
      h('pre', {}, r.symbolicated_backtrace || r.backtrace || '(none)'),
      r.symbolicated ? h('details', {}, h('summary', {}, 'Raw backtrace'), h('pre', {}, r.backtrace)) : null,
      r.app_log_tail ? h('details', {}, h('summary', {}, 'App log tail'), h('pre', {}, r.app_log_tail)) : null));
    view.replaceChildren(
      h('div', { class: 'row' }, h('button', { onclick: () => render() }, '← All crashes'), statusSel, del),
      h('h2', {}, g.title),
      h('dl', { class: 'kv' },
        h('dt', {}, 'Location'), h('dd', { class: 'mono' }, g.panic_location || '–'),
        h('dt', {}, 'Reports'), h('dd', {}, g.count + ' total (' + data.reports.length + ' kept)'),
        h('dt', {}, 'First / last seen'), h('dd', {}, fmtTime(g.first_seen) + ' / ' + fmtTime(g.last_seen)),
        h('dt', {}, 'Last version'), h('dd', {}, g.last_version)),
      ...cards);
  }

  // ---------------------------------------------------------------- symbols
  async function symbols() {
    const data = await api('GET', '/symbols');
    const byRelease = new Map();
    for (const s of data.symbols) {
      const key = s.version + '\u0000' + s.target;
      if (!byRelease.has(key)) byRelease.set(key, { version: s.version, target: s.target, files: [] });
      byRelease.get(key).files.push(s);
    }
    const rows = [...byRelease.values()].map((r) => h('tr', {},
      h('td', {}, h('strong', {}, r.version)),
      h('td', { class: 'mono' }, r.target),
      h('td', {}, r.files.map((f) => h('div', { class: 'mono' }, f.name + '  ' + fmtBytes(f.size) + ' (index ' + fmtBytes(f.cache_size) + ')'))),
      h('td', {}, fmtTime(Math.max(...r.files.map((f) => f.uploaded_at)))),
      h('td', {}, h('button', { class: 'danger', onclick: async () => {
        if (!confirm('Delete symbols for ' + r.version + ' / ' + r.target + '?')) return;
        await api('DELETE', '/symbols/' + encodeURIComponent(r.version) + '/' + encodeURIComponent(r.target));
        flash('Deleted'); symbols().catch(fail);
      } }, 'Delete'))));
    view.replaceChildren(
      h('p', { class: 'muted' }, 'Symbols are uploaded by CI: POST /api/v1/admin/symbols?version=…&target=…&name=… with the debug file as body and a SYMBOLS_TOKEN bearer token.'),
      rows.length
        ? h('table', { class: 'grid' },
            h('thead', {}, h('tr', {}, ['Release', 'Target', 'Files', 'Uploaded', ''].map((t) => h('th', {}, t)))),
            h('tbody', {}, rows))
        : h('p', { class: 'muted' }, 'No symbols uploaded yet.'));
  }

  // ---------------------------------------------------------------- shares
  async function shares() {
    const data = await api('GET', '/shares');
    const rows = data.shares.map((s) => h('tr', {},
      h('td', { class: 'mono' }, s.share_id),
      h('td', {}, fmtBytes(s.size)),
      h('td', {}, 'rev ' + s.revision),
      h('td', {}, String(s.comment_count)),
      h('td', {}, s.password_protected ? 'password' : 'link only'),
      h('td', {}, fmtTime(s.created_at)),
      h('td', {}, fmtRemaining(s.expires_at)),
      h('td', {}, h('button', { class: 'danger', onclick: async () => {
        if (!confirm('Force-revoke this share? Blob and comments are deleted immediately.')) return;
        await api('DELETE', '/shares/' + encodeURIComponent(s.share_id)); flash('Revoked'); shares().catch(fail);
      } }, 'Revoke'))));
    view.replaceChildren(
      h('p', { class: 'muted' }, 'Metadata only. The relay cannot see titles, content, keys or comment text.'),
      rows.length
        ? h('table', { class: 'grid' },
            h('thead', {}, h('tr', {}, ['Share', 'Size', 'Revision', 'Comments', 'Access', 'Created', 'Expires', ''].map((t) => h('th', {}, t)))),
            h('tbody', {}, rows))
        : h('p', { class: 'muted' }, 'No active shares.'));
  }

  // ---------------------------------------------------------------- health
  async function health() {
    const res = await fetch('/api/v1/health', { credentials: 'same-origin' });
    const d = await res.json();
    const j = d.janitor || {};
    const pct = Math.min(100, d.disk ? d.disk.used_percent : 0);
    const runNow = h('button', { onclick: async () => {
      const r = await api('POST', '/janitor/run', {}); flash('Janitor ran: ' + JSON.stringify(r.report)); health().catch(fail);
    } }, 'Run janitor now');
    view.replaceChildren(
      h('div', { class: 'card' },
        h('h3', {}, 'Status: ' + d.status),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Version'), h('dd', {}, d.version),
          h('dt', {}, 'Uptime'), h('dd', {}, fmtDuration(d.uptime_seconds)))),
      d.disk ? h('div', { class: 'card' },
        h('h3', {}, 'Disk (' + fmtBytes(d.disk.used_bytes) + ' of ' + fmtBytes(d.disk.cap_bytes) + ', ' + d.disk.used_percent + '%)'),
        h('div', { class: 'bar' }, (() => { const f = h('div'); f.style.width = pct + '%'; return f; })()),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Shares'), h('dd', {}, fmtBytes(d.disk.shares_bytes)),
          h('dt', {}, 'Symbols'), h('dd', {}, fmtBytes(d.disk.symbols_bytes)),
          h('dt', {}, 'Database'), h('dd', {}, fmtBytes(d.disk.db_bytes)))) : null,
      h('div', { class: 'card' },
        h('h3', {}, 'Janitor'),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Last run'), h('dd', {}, fmtTime(j.last_run_at)),
          h('dt', {}, 'Result'), h('dd', {}, j.last_ok == null ? 'not run yet' : j.last_ok ? 'ok' : 'failed: ' + (j.last_error || '')),
          h('dt', {}, 'Interval'), h('dd', {}, fmtDuration(j.interval_secs || 0)),
          h('dt', {}, 'Last sweep'), h('dd', { class: 'mono' }, j.last_report ? JSON.stringify(j.last_report) : '–')),
        h('div', { class: 'row' }, runNow)));
  }

  const tabs = { crashes: crashesList, symbols, shares, health };
  function render() {
    statusEl.textContent = '';
    document.querySelectorAll('#tabs button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === currentTab)));
    tabs[currentTab]().catch(fail);
  }
  document.getElementById('tabs').addEventListener('click', (e) => {
    const t = e.target.closest('button[data-tab]');
    if (t) { currentTab = t.dataset.tab; render(); }
  });
  render();
})();
