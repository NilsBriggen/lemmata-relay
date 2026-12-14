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
  // filters apply to both views; mode 'groups' lists crash groups, 'versions' rolls reports up per release
  const crashState = { mode: 'groups', status: '', version: '', os: '' };
  let crashFacets = { versions: [], os: [] };
  const qs = (o) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(o)) if (v) p.set(k, v);
    const s = p.toString();
    return s ? '?' + s : '';
  };

  function crashToolbar(total, noun) {
    const sel = (key, values, allLabel) => h('select', {
      'aria-label': allLabel,
      onchange: (e) => { crashState[key] = e.target.value; render(); },
    }, ['', ...values].map((v) => h('option', { value: v, selected: v === crashState[key] }, v || allLabel)));
    // keep a filter visible even when its value has no reports left (e.g. after deleting a group)
    const withCurrent = (list, cur) => (cur && !list.includes(cur) ? [cur, ...list] : list);
    const modeBtn = (mode, label) => h('button', {
      'aria-pressed': String(crashState.mode === mode),
      onclick: () => { crashState.mode = mode; render(); },
    }, label);
    const anyFilter = crashState.status || crashState.version || crashState.os;
    return h('div', { class: 'row' },
      h('span', { class: 'seg' }, modeBtn('groups', 'Groups'), modeBtn('versions', 'By version')),
      h('strong', {}, total + ' ' + noun + (total === 1 ? '' : 's')),
      crashState.mode === 'groups' ? sel('version', withCurrent(crashFacets.versions, crashState.version), 'all versions') : null,
      sel('os', withCurrent(crashFacets.os, crashState.os), 'all OSes'),
      sel('status', ['new', 'triaged', 'fixed'], 'all statuses'),
      anyFilter ? h('button', { onclick: () => { Object.assign(crashState, { status: '', version: '', os: '' }); render(); } }, 'Clear filters') : null);
  }

  async function loadFacets() {
    const f = await api('GET', '/crashes/versions');
    crashFacets = { versions: f.filters.versions, os: f.filters.os };
    return f;
  }

  async function crashes() {
    return crashState.mode === 'versions' ? crashVersions() : crashesList();
  }

  async function crashesList() {
    const [data] = await Promise.all([
      api('GET', '/crashes' + qs({ status: crashState.status, version: crashState.version, os: crashState.os })),
      loadFacets(),
    ]);
    const filtered = crashState.version || crashState.os;
    const rows = data.groups.map((g) => h('tr', { class: 'click', onclick: () => crashDetail(g.id) },
      h('td', {}, h('span', { class: 'badge ' + g.status }, g.status)),
      h('td', {}, h('strong', {}, g.title), h('div', { class: 'muted mono' }, g.panic_location || '')),
      h('td', {}, filtered ? g.matched_reports + ' of ' + g.count : String(g.count)),
      h('td', {}, g.last_version, g.versions.length > 1 ? h('div', { class: 'muted' }, g.versions.length + ' versions: ' + g.versions.join(', ')) : null),
      h('td', {}, g.os.join(', ')),
      h('td', {}, g.symbolicated ? 'yes' : h('span', { class: 'muted' }, 'no')),
      h('td', {}, fmtTime(g.last_seen))));
    view.replaceChildren(
      crashToolbar(data.total, 'crash group'),
      data.groups.length
        ? h('table', { class: 'grid' },
            h('thead', {}, h('tr', {}, ['Status', 'Crash', filtered ? 'Matching reports' : 'Reports', 'Last version', 'OS', 'Symbolicated', 'Last seen'].map((t) => h('th', {}, t)))),
            h('tbody', {}, rows))
        : h('p', { class: 'muted' }, filtered || crashState.status ? 'No crash groups match these filters.' : 'No crash reports. 🎉'));
  }

  async function crashVersions() {
    // the response's `filters` are unfiltered, so this one call also refreshes the dropdowns
    const data = await api('GET', '/crashes/versions' + qs({ status: crashState.status, os: crashState.os }));
    crashFacets = { versions: data.filters.versions, os: data.filters.os };
    const rows = data.versions.map((v) => h('tr', {
      class: 'click',
      title: 'Show the crash groups of ' + v.version,
      onclick: () => { Object.assign(crashState, { mode: 'groups', version: v.version }); render(); },
    },
      h('td', {}, h('strong', {}, v.version)),
      h('td', {}, String(v.reports)),
      h('td', {}, String(v.groups)),
      h('td', {},
        v.groups_by_status.new ? h('span', { class: 'badge new' }, v.groups_by_status.new + ' new') : null, ' ',
        v.groups_by_status.triaged ? h('span', { class: 'badge triaged' }, v.groups_by_status.triaged + ' triaged') : null, ' ',
        v.groups_by_status.fixed ? h('span', { class: 'badge fixed' }, v.groups_by_status.fixed + ' fixed') : null),
      h('td', {}, v.os.join(', ')),
      h('td', {}, v.symbolicated_reports + ' / ' + v.reports),
      h('td', {}, fmtTime(v.first_seen)),
      h('td', {}, fmtTime(v.last_seen))));
    view.replaceChildren(
      crashToolbar(data.versions.length, 'version'),
      h('p', { class: 'muted' }, 'Kept reports per app version (newest release first). Click a version to see its crash groups.'),
      data.versions.length
        ? h('table', { class: 'grid' },
            h('thead', {}, h('tr', {}, ['Version', 'Reports', 'Groups', 'Group status', 'OS', 'Symbolicated', 'First seen', 'Last seen'].map((t) => h('th', {}, t)))),
            h('tbody', {}, rows))
        : h('p', { class: 'muted' }, 'No crash reports match these filters.'));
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
      h('td', {}, r.files.map((f) => h('div', { class: 'mono' }, f.name + '  ' + fmtBytes(f.cache_size) + ' stored (debug file ' + fmtBytes(f.size) + ')'))),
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

  // ---------------------------------------------------------------- health & backups
  const badge = (state) => h('span', { class: 'badge ' + state }, state);
  function fmtAge(sec) { return sec == null ? '–' : fmtDuration(sec) + ' ago'; }

  function opsCard(title, c, explain, fields) {
    return h('div', { class: 'card' },
      h('h3', {}, title + ' ', badge(c.state)),
      h('p', { class: 'muted' }, explain),
      h('dl', { class: 'kv' },
        h('dt', {}, 'Last run'), h('dd', {}, fmtTime(c.last_run_at)),
        h('dt', {}, 'Last success'), h('dd', {}, c.last_ok_at ? fmtTime(c.last_ok_at) + ' (' + fmtAge(c.age_seconds) + ')' : 'never'),
        h('dt', {}, 'Stale after'), h('dd', {}, fmtDuration(c.max_age_seconds || 0)),
        c.error ? [h('dt', {}, 'Error'), h('dd', { class: 'err' }, c.error)] : null,
        fields.filter(([, v]) => v != null && v !== '').flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, String(v))])));
  }

  async function health() {
    const d = await api('GET', '/health');
    const s = d.service || {};
    const j = s.janitor || {};
    const ops = d.ops || {};
    const b = ops.backup || {}, rt = ops.restore_test || {}, mon = ops.monitor || {};
    const L = d.limits || {};
    const pct = Math.min(100, s.disk ? s.disk.used_percent : 0);
    const runNow = h('button', { onclick: async () => {
      const r = await api('POST', '/janitor/run', {}); flash('Janitor ran: ' + JSON.stringify(r.report)); health().catch(fail);
    } }, 'Run janitor now');
    const rate = (r) => (r ? r.burst + ' burst, ' + r.per_hour + '/h' : '–');
    view.replaceChildren(
      h('div', { class: 'row' },
        h('strong', {}, 'Service '), badge(s.status || 'unknown'),
        h('strong', {}, 'Backups & monitoring '), badge(ops.state || 'unknown'),
        h('button', { onclick: () => health().catch(fail) }, 'Refresh')),
      h('div', { class: 'cards' },
        h('div', { class: 'card' },
          h('h3', {}, 'Service ', badge(s.status || 'unknown')),
          h('dl', { class: 'kv' },
            h('dt', {}, 'Version'), h('dd', {}, s.version || '–'),
            h('dt', {}, 'Uptime'), h('dd', {}, fmtDuration(s.uptime_seconds || 0)))),
        s.disk ? h('div', { class: 'card' },
          h('h3', {}, 'Relay storage (' + fmtBytes(s.disk.used_bytes) + ' of ' + fmtBytes(s.disk.cap_bytes) + ', ' + s.disk.used_percent + '%)'),
          h('div', { class: 'bar' }, (() => { const f = h('div'); f.style.width = pct + '%'; return f; })()),
          h('dl', { class: 'kv' },
            h('dt', {}, 'Shares'), h('dd', {}, fmtBytes(s.disk.shares_bytes)),
            h('dt', {}, 'Symbols'), h('dd', {}, fmtBytes(s.disk.symbols_bytes)),
            h('dt', {}, 'Database'), h('dd', {}, fmtBytes(s.disk.db_bytes)))) : null,
        h('div', { class: 'card' },
          h('h3', {}, 'Janitor ', badge(j.last_ok == null ? 'unknown' : j.last_ok ? 'ok' : 'failed')),
          h('dl', { class: 'kv' },
            h('dt', {}, 'Last run'), h('dd', {}, fmtTime(j.last_run_at)),
            h('dt', {}, 'Result'), h('dd', {}, j.last_ok == null ? 'not run yet' : j.last_ok ? 'ok' : 'failed: ' + (j.last_error || '')),
            h('dt', {}, 'Interval'), h('dd', {}, fmtDuration(j.interval_secs || 0)),
            h('dt', {}, 'Last sweep'), h('dd', { class: 'mono' }, j.last_report ? JSON.stringify(j.last_report) : '–')),
          h('div', { class: 'row' }, runNow))),
      h('h2', {}, 'Backups & monitoring'),
      h('p', { class: 'muted' }, 'Reported by the host\'s ops scripts (cron, UTC). Backups hold crash reports and symbols only: shares and comments are never backed up.'),
      h('div', { class: 'cards' },
        opsCard('Nightly backup', b, 'sqlite3 .backup + symbols, daily 01:30 UTC', [
          ['Backup', b.stamp], ['Size', b.size_bytes != null ? fmtBytes(b.size_bytes) : null],
          ['Crash reports', b.rows_crashes], ['Crash groups', b.rows_crash_groups],
          ['Symbol files', b.symbol_files], ['Backups kept', b.backups_kept != null ? b.backups_kept + ' (' + b.keep_days + ' days)' : null],
          ['Backup disk free', b.backup_fs_free_bytes != null ? fmtBytes(b.backup_fs_free_bytes) : null]]),
        opsCard('Restore test', rt, 'restores the newest backup and boots the deployed image on it, Sundays 01:45 UTC', [
          ['Backup tested', rt.backup], ['Image', rt.image], ['Crash reports', rt.rows_crashes]]),
        opsCard('Monitor', mon, 'public health + container + host disk, every 5 minutes', [
          ['HTTP', mon.http_code], ['Container', mon.container], ['Host disks', mon.host_disks],
          ['Alert at', mon.disk_alert_percent != null ? mon.disk_alert_percent + '%' : null]])),
      h('h2', {}, 'Enforced limits'),
      h('div', { class: 'card' },
        h('dl', { class: 'kv' },
          h('dt', {}, 'Crash report'), h('dd', {}, '≤ ' + fmtBytes(L.max_crash_bytes || 0) + ', kept ' + L.crash_retention_days + ' days, ' + L.max_reports_per_group + ' per group'),
          h('dt', {}, 'Share'), h('dd', {}, '≤ ' + fmtBytes(L.max_share_bytes || 0) + ', TTL ' + (L.share_ttl_days || []).join(' / ') + ' days (default ' + L.default_share_ttl_days + ')'),
          h('dt', {}, 'Comments'), h('dd', {}, '≤ ' + fmtBytes(L.max_comment_bytes || 0) + ' each, ' + L.max_comments_per_share + ' per share'),
          h('dt', {}, 'Symbols upload'), h('dd', {}, '≤ ' + fmtBytes(L.max_symbol_bytes || 0)),
          h('dt', {}, 'Disk cap'), h('dd', {}, fmtBytes(L.disk_cap_bytes || 0)),
          h('dt', {}, 'Rate limits / IP'), h('dd', {}, 'crashes ' + rate((L.rate_limits || {}).crash) + '; share writes ' + rate((L.rate_limits || {}).share_write) + '; comments ' + rate((L.rate_limits || {}).comment)))));
  }

  const tabs = { crashes, symbols, shares, health };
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
