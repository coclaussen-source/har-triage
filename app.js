/* HAR Triage - UI layer */
(function () {
  'use strict';
  const H = window.HarTriage;
  const $ = (id) => document.getElementById(id);
  const state = { har: null, result: null, fileName: '', filter: 'all', query: '', selected: null };

  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  // ---------- loading ----------
  function loadText(text, name) {
    $('error').hidden = true;
    let har;
    try { har = JSON.parse(text); } catch (e) { return showError('Could not parse that file as JSON. Is it a .har export?'); }
    loadHar(har, name);
  }

  function loadHar(har, name) {
    try {
      state.result = H.analyze(har);
    } catch (e) { return showError(e.message); }
    state.har = har;
    state.fileName = name;
    state.filter = 'all';
    state.query = '';
    $('search').value = '';
    document.querySelectorAll('.chip').forEach((c) => c.classList.toggle('active', c.dataset.f === 'all'));
    $('drop').hidden = true;
    $('results').hidden = false;
    render();
  }

  function showError(msg) {
    $('error').textContent = msg;
    $('error').hidden = false;
  }

  function readFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => loadText(reader.result, file.name);
    reader.onerror = () => showError('Could not read that file.');
    reader.readAsText(file);
  }

  // ---------- rendering ----------
  function render() {
    const { stats, meta, findings } = state.result;
    $('fileName').textContent = state.fileName;
    $('fileMeta').textContent = [
      meta.captured ? 'Captured ' + meta.captured.toLocaleString() : '',
      meta.browser || meta.creator,
      stats.hosts.length + ' host' + (stats.hosts.length === 1 ? '' : 's')
    ].filter(Boolean).join(' · ');

    const card = (k, v, cls) => `<div class="card ${cls || ''}"><div class="k">${k}</div><div class="v">${v}</div></div>`;
    const high = findings.filter((f) => f.severity === 'high').length;
    $('cards').innerHTML = [
      card('Requests', stats.total),
      card('Failed', stats.failed, stats.failed ? 'bad' : 'good'),
      card('Server errors (5xx)', stats.serverErrors, stats.serverErrors ? 'bad' : 'good'),
      card('Auth failures', stats.authIssues, stats.authIssues ? 'bad' : 'good'),
      card('Slow (&gt;3 s)', stats.slow, stats.slow ? 'warn' : 'good'),
      card('High-severity findings', high, high ? 'bad' : 'good'),
      card('Transferred', H.prettyBytes(stats.bytes)),
      card('Session span', H.prettyMs(stats.spanMs))
    ].join('');

    $('findingCount').textContent = findings.length + ' total';
    $('findings').innerHTML = findings.length
      ? findings.map((f, i) => `
        <li class="finding sev-${f.severity}" data-i="${i}" tabindex="0">
          <div class="head"><span class="sev">${f.severity}</span><span class="title">${esc(f.title)}</span></div>
          <p class="detail">${esc(f.detail)}</p>
          <p class="hint"><b>Next step:</b> ${esc(f.hint)}</p>
        </li>`).join('')
      : '<li class="empty">No problems found. Every request succeeded in a reasonable time.</li>';

    renderRows();
  }

  function matches(r) {
    const f = state.filter;
    if (f === 'failed' && !(r.status === 0 || r.status >= 400)) return false;
    if (f === 'api' && !['fetch', 'xhr', 'preflight'].includes(r.type)) return false;
    if (f === 'slow' && r.time < 1000) return false;
    if (f === 'flagged' && !r.findings.length) return false;
    const q = state.query.trim().toLowerCase();
    if (!q) return true;
    const hay = [r.method, r.status, r.url, r.type, r.error, ...r.correlation.map((c) => c.value)].join(' ').toLowerCase();
    return q.split(/\s+/).every((t) => hay.includes(t));
  }

  function worst(r) {
    const order = ['high', 'medium', 'low', 'info'];
    return r.findings.map((f) => f.severity).sort((a, b) => order.indexOf(a) - order.indexOf(b))[0];
  }

  function renderRows() {
    const reqs = state.result.requests;
    const t0 = reqs.length ? reqs[0].started.getTime() : 0;
    const span = Math.max(1, state.result.stats.spanMs);
    const rows = reqs.filter(matches).map((r) => {
      const left = ((r.started.getTime() - t0) / span) * 100;
      const width = Math.max(0.6, (r.time / span) * 100);
      const sev = worst(r);
      const failed = r.status === 0 || r.status >= 400;
      return `<tr data-id="${r.id}" class="${sev ? 'flag-' + sev : ''}">
        <td class="muted">${r.id}</td>
        <td class="method">${esc(r.method)}</td>
        <td class="status s${String(r.status)[0]}">${r.status || (r.error ? 'ERR' : '0')}</td>
        <td class="url" title="${esc(H.redactUrl(r.url))}"><span class="host">${esc(r.host)}</span>${esc(r.safePath)}</td>
        <td class="muted">${esc(r.type)}</td>
        <td class="r">${H.prettyBytes(r.size)}</td>
        <td class="r">${H.prettyMs(r.time)}</td>
        <td><div class="tl"><span class="${failed ? 'bad' : ''}" style="left:${Math.min(left, 99.4)}%;width:${Math.min(width, 100 - Math.min(left, 99.4))}%"></span></div></td>
      </tr>`;
    });
    $('rows').innerHTML = rows.join('') || '<tr><td colspan="8" class="muted" style="text-align:center;padding:20px">No requests match.</td></tr>';
  }

  // ---------- detail drawer ----------
  function maskVal(name, value) {
    if (!$('mask').checked) return esc(value);
    if (H.SENSITIVE_HEADERS.includes(String(name).toLowerCase()) || H.SENSITIVE_KEY_RE.test(name)) {
      return '<span class="masked">REDACTED</span>';
    }
    return esc(String(value).replace(/eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g, 'REDACTED_JWT'));
  }

  function kvTable(list) {
    if (!list || !list.length) return '<p class="muted small">None</p>';
    return '<table class="kv">' + list.map((h) => `<tr><td>${esc(h.name)}</td><td>${maskVal(h.name, h.value)}</td></tr>`).join('') + '</table>';
  }

  function body(text, mime) {
    if (!text) return '<p class="muted small">Empty (or not captured in this HAR)</p>';
    let shown = $('mask').checked ? H.redactText(text) : text;
    const j = H.tryJson(shown);
    if (j) shown = JSON.stringify(j, null, 2);
    const LIMIT = 20000;
    const cut = shown.length > LIMIT;
    return `<pre class="code">${esc(cut ? shown.slice(0, LIMIT) : shown)}</pre>` + (cut ? `<p class="muted small">Showing first ${LIMIT.toLocaleString()} characters.</p>` : '');
  }

  function timingBar(r) {
    const p = r.breakdown.parts;
    const keys = ['queued', 'dns', 'connect', 'send', 'wait', 'receive'];
    const labels = { queued: 'Queued', dns: 'DNS', connect: 'Connect + TLS', send: 'Send', wait: 'Waiting (TTFB)', receive: 'Download' };
    const total = keys.reduce((n, k) => n + p[k], 0) || 1;
    return `<div class="timing">${keys.map((k) => p[k] ? `<div class="c-${k}" style="width:${(p[k] / total) * 100}%" title="${labels[k]}: ${H.prettyMs(p[k])}"></div>` : '').join('')}</div>
      <div class="legend">${keys.filter((k) => p[k]).map((k) => `<span><i class="c-${k}"></i>${labels[k]} ${H.prettyMs(p[k])}</span>`).join('')}</div>`;
  }

  function jwtBlock(r) {
    if (!r.jwt) return '';
    const p = r.jwt.payload || {};
    const fmt = (sec) => (typeof sec === 'number' ? new Date(sec * 1000).toLocaleString() : '-');
    const flag = typeof p.exp === 'number'
      ? (r.jwt.expiredAtRequest ? `<span class="jwt-flag bad">EXPIRED at request time</span>` : `<span class="jwt-flag good">valid at request time</span>`)
      : '';
    const rows = [
      ['Found in', r.jwt.source], ['Algorithm', (r.jwt.header || {}).alg], ['Issuer (iss)', p.iss], ['Subject (sub)', p.sub],
      ['Audience (aud)', Array.isArray(p.aud) ? p.aud.join(', ') : p.aud], ['Scopes', p.scope || p.scp],
      ['Issued (iat)', fmt(p.iat)], ['Expires (exp)', fmt(p.exp)]
    ].filter(([, v]) => v != null && v !== '');
    return `<h3>Access token (JWT) ${flag}</h3>
      <table class="kv">${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('')}</table>
      <p class="muted small">Decoded locally. The signature is not verified; this is for reading claims only.</p>`;
  }

  function openDrawer(id) {
    const r = state.result.requests.find((x) => x.id === id);
    if (!r) return;
    state.selected = r;
    $('drawerTitle').innerHTML = `<span class="status s${String(r.status)[0]}">${r.status || 'ERR'}</span> ${esc(r.method)} ${esc(H.redactUrl(r.url))}`;
    const overview = [
      { name: 'Status', value: (r.status || 'No response') + ' ' + r.statusText + (r.error ? ' (' + r.error + ')' : '') },
      { name: 'Started', value: r.started.toISOString() },
      { name: 'Duration', value: H.prettyMs(r.time) },
      { name: 'Type', value: r.type + (r.mime ? ' · ' + r.mime : '') },
      { name: 'Size', value: H.prettyBytes(r.size) },
      ...(r.redirectURL ? [{ name: 'Redirects to', value: r.redirectURL }] : []),
      ...r.correlation
    ];
    $('drawerBody').innerHTML = `
      ${r.findings.length ? `<h3>Findings</h3>${r.findings.map((f) => `<div class="finding sev-${f.severity}" style="cursor:default;margin-bottom:8px"><div class="head"><span class="sev">${f.severity}</span><span class="title">${esc(f.title)}</span></div><p class="hint"><b>Next step:</b> ${esc(f.hint)}</p></div>`).join('')}` : ''}
      <h3>Overview</h3>${kvTable(overview.map((o) => ({ name: o.name, value: String(o.value) })))}
      <h3>Timing</h3>${timingBar(r)}
      ${jwtBlock(r)}
      ${r.queryString.length ? `<h3>Query parameters</h3>${kvTable(r.queryString)}` : ''}
      <h3>Request headers</h3>${kvTable(r.reqHeaders)}
      ${r.postData ? `<h3>Request body</h3>${body(r.postData.text, r.postData.mimeType)}` : ''}
      <h3>Response headers</h3>${kvTable(r.respHeaders)}
      <h3>Response body</h3>${r.responseEncoding === 'base64' ? '<p class="muted small">Binary content (base64) not shown.</p>' : body(r.responseText, r.mime)}
    `;
    $('drawer').classList.add('open');
    $('drawer').setAttribute('aria-hidden', 'false');
    $('scrim').hidden = false;
    $('drawerBody').scrollTop = 0;
  }

  function closeDrawer() {
    $('drawer').classList.remove('open');
    $('drawer').setAttribute('aria-hidden', 'true');
    $('scrim').hidden = true;
    state.selected = null;
  }

  // ---------- actions ----------
  let toastTimer;
  function toast(msg) {
    $('toast').textContent = msg;
    $('toast').hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { $('toast').hidden = true; }, 2200);
  }

  async function copy(text, okMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(okMsg);
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      toast(okMsg);
    }
  }

  function download(name, text) {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---------- wiring ----------
  const drop = $('drop');
  $('pick').addEventListener('click', (e) => { e.stopPropagation(); $('file').click(); });
  drop.addEventListener('click', (e) => { if (e.target === drop || e.target.closest('.drop-title')) $('file').click(); });
  $('file').addEventListener('change', (e) => readFile(e.target.files[0]));
  ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', (e) => readFile(e.dataTransfer.files[0]));
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => { e.preventDefault(); if (!$('results').hidden && e.dataTransfer.files[0]) readFile(e.dataTransfer.files[0]); });

  $('sample').addEventListener('click', (e) => { e.stopPropagation(); loadHar(window.SAMPLE_HAR, 'acme-scheduler.har (sample)'); });
  $('reset').addEventListener('click', () => { $('results').hidden = true; $('drop').hidden = false; $('file').value = ''; closeDrawer(); });
  $('copySummary').addEventListener('click', () => copy(H.escalationSummary(state.result, state.fileName), 'Escalation summary copied. Paste it into the ticket.'));
  $('downloadRedacted').addEventListener('click', () => {
    const name = state.fileName.replace(/\s*\(sample\)$/, '').replace(/\.har$|\.json$/i, '') + '.redacted.har';
    download(name, JSON.stringify(H.redactHar(state.har), null, 2));
    toast('Redacted HAR downloaded: tokens, cookies and keys removed.');
  });

  $('filters').addEventListener('click', (e) => {
    const b = e.target.closest('.chip');
    if (!b) return;
    state.filter = b.dataset.f;
    document.querySelectorAll('.chip').forEach((c) => c.classList.toggle('active', c === b));
    renderRows();
  });
  $('search').addEventListener('input', (e) => { state.query = e.target.value; renderRows(); });
  $('rows').addEventListener('click', (e) => { const tr = e.target.closest('tr[data-id]'); if (tr) openDrawer(Number(tr.dataset.id)); });
  $('findings').addEventListener('click', (e) => {
    const li = e.target.closest('.finding');
    if (!li) return;
    const f = state.result.findings[Number(li.dataset.i)];
    if (f) openDrawer(f.requestIds[0]);
  });
  $('findings').addEventListener('keydown', (e) => { if (e.key === 'Enter') e.target.click(); });
  $('closeDrawer').addEventListener('click', closeDrawer);
  $('scrim').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
  $('mask').addEventListener('change', () => { if (state.selected) openDrawer(state.selected.id); });
  $('copyCurl').addEventListener('click', () => {
    if (state.selected) copy(H.toCurl(state.selected, { mask: $('mask').checked }), $('mask').checked ? 'cURL copied (secrets masked).' : 'cURL copied with real credentials. Handle with care.');
  });

  // Deep link: ?sample opens the demo straight away (handy for a portfolio link)
  if (/[?&]sample\b/.test(location.search) && window.SAMPLE_HAR) loadHar(window.SAMPLE_HAR, 'acme-scheduler.har (sample)');
})();
