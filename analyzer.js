/*
 * HAR Triage - analysis engine
 * Pure functions with no DOM access, so they run in the browser and in Node (for tests).
 */
(function (root) {
  'use strict';

  const SENSITIVE_HEADERS = [
    'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'api-key',
    'x-auth-token', 'x-access-token', 'x-csrf-token', 'x-xsrf-token', 'x-amz-security-token'
  ];
  const SENSITIVE_KEY_RE = /(pass(word|wd)?|secret|token|api[_-]?key|apikey|session|ssn|card(number)?|cvv|signature|^sig$|^code$|^key$|client_secret)/i;
  const JWT_RE = /eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g;
  const CORRELATION_HEADERS = [
    'x-request-id', 'x-correlation-id', 'request-id', 'x-amzn-requestid', 'x-amz-request-id',
    'x-amz-cf-id', 'x-amzn-trace-id', 'cf-ray', 'x-trace-id', 'traceparent', 'x-b3-traceid',
    'x-datadog-trace-id', 'x-cloud-trace-context', 'x-github-request-id'
  ];
  const SLOW_MS = 3000;
  const SLUGGISH_MS = 1000;
  const LARGE_BYTES = 1024 * 1024;
  const SEVERITY_RANK = { high: 0, medium: 1, low: 2, info: 3 };

  // ---------- helpers ----------
  function header(list, name) {
    const n = name.toLowerCase();
    const h = (list || []).find((x) => String(x.name).toLowerCase() === n);
    return h ? h.value : undefined;
  }
  const pos = (v) => (typeof v === 'number' && v > 0 ? v : 0);

  function b64urlDecode(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    if (typeof atob === 'function') {
      const bin = atob(s);
      try {
        return decodeURIComponent(Array.from(bin, (c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join(''));
      } catch (_) { return bin; }
    }
    return Buffer.from(s, 'base64').toString('utf8');
  }

  function decodeJwt(token) {
    const parts = String(token).split('.');
    if (parts.length < 2) return null;
    try {
      return { header: JSON.parse(b64urlDecode(parts[0])), payload: JSON.parse(b64urlDecode(parts[1])) };
    } catch (_) { return null; }
  }

  function safeUrl(u) {
    try { return new URL(u); } catch (_) { return null; }
  }

  function prettyBytes(n) {
    if (!n || n < 0) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n) + ' ' + u[i];
  }

  function prettyMs(ms) {
    if (ms == null || ms < 0) return '-';
    return ms >= 1000 ? (ms / 1000).toFixed(2) + ' s' : Math.round(ms) + ' ms';
  }

  function tryJson(text) {
    if (!text || typeof text !== 'string') return null;
    const t = text.trim();
    if (!(t.startsWith('{') || t.startsWith('['))) return null;
    try { return JSON.parse(t); } catch (_) { return null; }
  }

  // Pull a human-readable error message out of a JSON error body.
  function errorMessage(text) {
    const j = tryJson(text);
    if (!j || typeof j !== 'object') return null;
    const pick = (o) => o && (o.error_description || o.message || o.detail || o.title ||
      (typeof o.error === 'string' ? o.error : null));
    return pick(j) || pick(j.error) || (Array.isArray(j.errors) && pick(j.errors[0])) || null;
  }

  function resourceType(entry) {
    if (entry._resourceType) return entry._resourceType;
    const m = ((entry.response && entry.response.content && entry.response.content.mimeType) || '').toLowerCase();
    if (m.includes('html')) return 'document';
    if (m.includes('javascript')) return 'script';
    if (m.includes('css')) return 'stylesheet';
    if (m.startsWith('image/')) return 'image';
    if (m.includes('font')) return 'font';
    if (m.includes('json') || m.includes('xml')) return 'fetch';
    return 'other';
  }

  // Where did the time go?
  function timingBreakdown(t) {
    t = t || {};
    const parts = {
      queued: pos(t.blocked),
      dns: pos(t.dns),
      connect: pos(t.connect), // per HAR spec, connect already includes ssl
      send: pos(t.send),
      wait: pos(t.wait),
      receive: pos(t.receive)
    };
    const network = parts.dns + parts.connect;
    const buckets = [
      ['server', parts.wait, 'Server think time (waiting for first byte)'],
      ['download', parts.receive, 'Downloading the response'],
      ['network', network, 'DNS lookup / connection / TLS'],
      ['queued', parts.queued, 'Queued in the browser before sending']
    ].sort((a, b) => b[1] - a[1]);
    return { parts, dominant: buckets[0][0], dominantLabel: buckets[0][2], dominantMs: buckets[0][1] };
  }

  function findJwt(req) {
    const auth = header(req.headers, 'authorization');
    if (auth && /^bearer\s+/i.test(auth)) {
      const tok = auth.replace(/^bearer\s+/i, '').trim();
      const d = decodeJwt(tok);
      if (d) return { source: 'Authorization header', token: tok, ...d };
    }
    for (const q of req.queryString || []) {
      if (/^(access_token|id_token|token|jwt)$/i.test(q.name)) {
        const d = decodeJwt(q.value);
        if (d) return { source: 'query param "' + q.name + '"', token: q.value, ...d };
      }
    }
    return null;
  }

  // ---------- normalize ----------
  function normalize(entry, id) {
    const req = entry.request || {};
    const res = entry.response || {};
    const u = safeUrl(req.url);
    const started = new Date(entry.startedDateTime);
    const content = res.content || {};
    const size = Math.max(pos(content.size), pos(res.bodySize), pos(res._transferSize));
    const correlation = CORRELATION_HEADERS
      .map((n) => ({ name: n, value: header(res.headers, n) }))
      .filter((h) => h.value);
    const jwt = findJwt(req);
    if (jwt && jwt.payload && typeof jwt.payload.exp === 'number') {
      jwt.expiredAtRequest = jwt.payload.exp * 1000 < started.getTime();
      jwt.secondsPastExp = Math.round((started.getTime() - jwt.payload.exp * 1000) / 1000);
    }
    return {
      id,
      method: req.method || 'GET',
      url: req.url || '',
      host: u ? u.host : '',
      origin: u ? u.origin : '',
      protocol: u ? u.protocol : '',
      path: u ? u.pathname + u.search : req.url,
      safePath: (function () { const su = safeUrl(redactUrl(req.url || '')); return su ? su.pathname + su.search : redactUrl(req.url || ''); })(),
      status: typeof res.status === 'number' ? res.status : 0,
      statusText: res.statusText || '',
      error: res._error || null,
      started,
      time: pos(entry.time),
      timings: entry.timings || {},
      breakdown: timingBreakdown(entry.timings),
      type: resourceType(entry),
      mime: content.mimeType || '',
      size,
      reqHeaders: req.headers || [],
      respHeaders: res.headers || [],
      queryString: req.queryString || [],
      postData: req.postData || null,
      responseText: content.text || '',
      responseEncoding: content.encoding || '',
      redirectURL: res.redirectURL || header(res.headers, 'location') || '',
      correlation,
      jwt,
      findings: []
    };
  }

  // ---------- analysis ----------
  function analyze(har) {
    if (!har || !har.log || !Array.isArray(har.log.entries)) {
      throw new Error('This does not look like a HAR file (missing log.entries).');
    }
    const log = har.log;
    const entries = log.entries.slice().sort(
      (a, b) => new Date(a.startedDateTime) - new Date(b.startedDateTime)
    );
    const requests = entries.map((e, i) => normalize(e, i + 1));
    const findings = [];

    const pageDoc = requests.find((r) => r.type === 'document' && r.status >= 200 && r.status < 300) || requests[0];
    const pageOrigin = pageDoc ? pageDoc.origin : '';
    const pageIsHttps = pageDoc ? pageDoc.protocol === 'https:' : false;

    function add(sev, title, detail, reqs, hint, category) {
      const f = { severity: sev, title, detail, hint, category, requestIds: reqs.map((r) => r.id) };
      findings.push(f);
      reqs.forEach((r) => r.findings.push(f));
    }

    const failedPreflights = new Set(
      requests.filter((r) => r.method === 'OPTIONS' && (r.status === 0 || r.status >= 300)).map((r) => r.url)
    );

    const sluggish = [];
    const large = [];

    for (const r of requests) {
      const label = r.method + ' ' + r.host + r.safePath;
      const msg = errorMessage(r.responseText);
      const msgPart = msg ? ' Server said: "' + msg + '".' : '';
      const crossOrigin = pageOrigin && r.origin && r.origin !== pageOrigin;

      // No response at all
      if (r.status === 0 || r.error) {
        if (r.error && /BLOCKED_BY_CLIENT/i.test(r.error)) {
          add('low', 'Blocked by a browser extension', label + ' was blocked in the browser (' + r.error + ').', [r],
            'Usually an ad/privacy blocker. Harmless for analytics; if it is an app request, have the user retry in an Incognito window with extensions off.', 'blocked');
        } else if (failedPreflights.has(r.url)) {
          add('high', 'Request blocked by CORS (preflight rejected)', label + ' never ran because its CORS preflight (OPTIONS) was rejected.', [r],
            'The API at ' + r.host + ' must answer OPTIONS with a 2xx and Access-Control-Allow-Origin: ' + (pageOrigin || '<app origin>') + '. Escalate to whoever owns that API or its allowed-origins config.', 'cors');
        } else {
          add('high', 'Request failed with no response', label + ' got no HTTP response' + (r.error ? ' (' + r.error + ')' : '') + '.', [r],
            crossOrigin
              ? 'Cross-origin call: check the console for a CORS error. Otherwise suspect network/DNS/VPN/firewall, or the request was cancelled by navigation.'
              : 'Suspect network/VPN/firewall, a DNS problem, or the request was cancelled by a page navigation.', 'network');
        }
        continue;
      }

      if (r.method === 'OPTIONS' && r.status >= 300) {
        add('high', 'CORS preflight failed (' + r.status + ')', 'Preflight to ' + r.host + r.safePath + ' returned ' + r.status + ' ' + r.statusText + '.', [r],
          'The browser will block the real request. The server must allow the app origin (' + (pageOrigin || 'the app origin') + '), method and headers listed in Access-Control-Request-*.', 'cors');
        continue;
      }

      const s = r.status;
      if (s >= 500) {
        const retry = header(r.respHeaders, 'retry-after');
        const hints = {
          500: 'Unhandled server exception. Send engineering the request ID and timestamp so they can find the stack trace in the logs.',
          502: 'A gateway/proxy got a bad answer from the service behind it. Check status pages for the upstream service.',
          503: 'Service unavailable: overloaded, deploying, in maintenance, or a dependency is down. Check status pages and whether it is intermittent.',
          504: 'A gateway timed out waiting for the service behind it. Often a slow database query or a hung dependency.'
        };
        const slowNote = r.time >= SLOW_MS ? ' (' + r.breakdown.dominantLabel.toLowerCase() + ': ' + prettyMs(r.breakdown.dominantMs) + ')' : '';
        add('high', s + ' ' + (r.statusText || 'Server error'), label + ' failed after ' + prettyMs(r.time) + slowNote + '.' + msgPart + (retry ? ' Retry-After: ' + retry + '.' : ''), [r],
          hints[s] || 'Server-side failure. Escalate with the request ID, timestamp and request payload.', 'server');
      } else if (s === 401) {
        let detail = label + ' was rejected as unauthenticated.' + msgPart;
        let hint = 'The session or token is missing/invalid. Have the user sign out and back in; if it recurs, check token refresh and SSO config.';
        if (r.jwt && r.jwt.expiredAtRequest) {
          detail += ' The bearer token had expired ' + Math.round(r.jwt.secondsPastExp / 60) + ' min before this request.';
          hint = 'The app sent an expired access token, so the token refresh flow likely failed. Check the refresh token / silent auth (e.g. Auth0 or OAuth refresh) and session lifetime settings.';
        }
        const wa = header(r.respHeaders, 'www-authenticate');
        if (wa) detail += ' WWW-Authenticate: ' + wa;
        add('high', '401 Unauthorized', detail, [r], hint, 'auth');
      } else if (s === 403) {
        let detail = label + ' was rejected: the user is authenticated but not allowed.' + msgPart;
        if (r.jwt && r.jwt.payload && r.jwt.payload.scope) detail += ' Token scopes: ' + r.jwt.payload.scope + '.';
        add('high', '403 Forbidden', detail, [r],
          'Check the user\'s role/permissions, plan entitlements, token scopes, or an IP/WAF rule.', 'auth');
      } else if (s === 429) {
        const retry = header(r.respHeaders, 'retry-after');
        add('medium', '429 Rate limited', label + ' hit a rate limit.' + (retry ? ' Retry-After: ' + retry + ' s.' : ''), [r],
          'Something is calling this endpoint too often (polling loop, retry storm, or a shared API key). Check request volume for this account.', 'ratelimit');
      } else if (s === 404) {
        const minor = /favicon|\.map$/i.test(r.path) || !['fetch', 'xhr', 'document'].includes(r.type);
        add(minor ? 'low' : 'medium', '404 Not Found', label + ' does not exist.' + msgPart, [r],
          minor ? 'Static asset missing. Cosmetic unless the page looks broken.' : 'Wrong URL/ID, a deleted record, or a frontend/backend version mismatch after a deploy.', 'client');
      } else if (s >= 400) {
        add('medium', s + ' ' + (r.statusText || 'Client error'), label + ' was rejected.' + msgPart, [r],
          s === 400 || s === 422 ? 'The server rejected the payload. Compare the request body with the API docs; the error message usually names the bad field.' : 'Client-side error. Review the request and response bodies.', 'client');
      }

      // Redirect loops
      if (s >= 300 && s < 400) {
        const same = requests.filter((x) => x.url === r.url && x.status >= 300 && x.status < 400);
        if (same.length >= 3 && same[0].id === r.id) {
          add('high', 'Redirect loop', r.url + ' redirected ' + same.length + ' times.', same,
            'Classic causes: SSO/cookie loop (cookie blocked or wrong domain), http/https or www/non-www rules fighting each other.', 'redirect');
        }
      }

      // Performance
      if (r.time >= SLOW_MS && s < 400) {
        const b = r.breakdown;
        add('medium', 'Slow request (' + prettyMs(r.time) + ')', label + ' took ' + prettyMs(r.time) + '. Most of it: ' + b.dominantLabel.toLowerCase() + ' (' + prettyMs(b.dominantMs) + ').', [r],
          b.dominant === 'server' ? 'Backend is slow to respond. Send the request ID to engineering (often a slow query or a slow dependency).'
            : b.dominant === 'download' ? 'Large or slow download. Check response size and the user\'s bandwidth.'
            : b.dominant === 'network' ? 'Time spent connecting. Suspect DNS, VPN, proxy, or distance to the server.'
            : 'Browser queued the request (too many parallel requests or a busy main thread).', 'performance');
      } else if (r.time >= SLUGGISH_MS && s < 400 && r.type !== 'document') {
        sluggish.push(r);
      }
      if (r.size >= LARGE_BYTES) large.push(r);
    }

    // Security / hygiene checks across all requests
    const mixed = requests.filter((r) => pageIsHttps && r.protocol === 'http:' && r.type !== 'document');
    if (mixed.length) {
      add('medium', 'Insecure HTTP request on an HTTPS page', mixed.length + ' request(s) used plain http:// (' + mixed.map((r) => r.host).join(', ') + ').', mixed,
        'Mixed content. Browsers may block it or show "Not secure". Update the asset/API URL to https://.', 'security');
    }
    const secretsInUrl = requests.filter((r) => r.queryString.some((q) => SENSITIVE_KEY_RE.test(q.name) && q.value));
    if (secretsInUrl.length) {
      add('medium', 'Credentials in the URL', secretsInUrl.length + ' request(s) put a secret-looking value in the query string (' +
        Array.from(new Set(secretsInUrl.flatMap((r) => r.queryString.filter((q) => SENSITIVE_KEY_RE.test(q.name)).map((q) => q.name)))).join(', ') + ').', secretsInUrl,
        'URLs end up in logs, history and Referer headers. Move keys to a header, and redact this HAR before sharing it.', 'security');
    }
    if (sluggish.length) {
      add('low', sluggish.length + ' request(s) between 1 and 3 seconds', sluggish.map((r) => r.method + ' ' + r.host + r.safePath + ' (' + prettyMs(r.time) + ')').join('; '), sluggish,
        'Not broken, but worth watching if users report the page feels slow.', 'performance');
    }
    if (large.length) {
      add('low', large.length + ' large response(s) over 1 MB', large.map((r) => r.host + r.safePath + ' (' + prettyBytes(r.size) + ')').join('; '), large,
        'Large bundles and exports slow things down on weak connections.', 'performance');
    }

    findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.requestIds[0] - b.requestIds[0]);

    const first = requests[0];
    const endMs = Math.max(...requests.map((r) => r.started.getTime() + r.time));
    const ua = first ? header(first.reqHeaders, 'user-agent') : '';
    const stats = {
      total: requests.length,
      failed: requests.filter((r) => r.status === 0 || r.status >= 400).length,
      serverErrors: requests.filter((r) => r.status >= 500).length,
      clientErrors: requests.filter((r) => r.status >= 400 && r.status < 500).length,
      noResponse: requests.filter((r) => r.status === 0).length,
      authIssues: requests.filter((r) => r.status === 401 || r.status === 403).length,
      slow: requests.filter((r) => r.time >= SLOW_MS).length,
      bytes: requests.reduce((n, r) => n + r.size, 0),
      spanMs: first ? endMs - first.started.getTime() : 0,
      hosts: Array.from(new Set(requests.map((r) => r.host).filter(Boolean)))
    };
    const page = (log.pages && log.pages[0]) || {};
    const meta = {
      creator: log.creator ? (log.creator.name + ' ' + (log.creator.version || '')).trim() : '',
      browser: log.browser ? (log.browser.name + ' ' + (log.browser.version || '')).trim() : '',
      userAgent: ua || '',
      pageTitle: page.title || (pageDoc ? pageDoc.url : ''),
      pageOrigin,
      captured: first ? first.started : null,
      onLoad: page.pageTimings ? page.pageTimings.onLoad : null
    };
    return { requests, findings, stats, meta };
  }

  // ---------- escalation summary ----------
  function escalationSummary(result, fileName) {
    const { requests, findings, stats, meta } = result;
    const byId = new Map(requests.map((r) => [r.id, r]));
    const lines = [];
    lines.push('HAR TRIAGE SUMMARY');
    lines.push('File: ' + (fileName || 'capture.har') + (meta.captured ? ' | Captured: ' + meta.captured.toISOString() : ''));
    if (meta.pageTitle) lines.push('Page: ' + meta.pageTitle);
    lines.push('Requests: ' + stats.total + ' | Failed: ' + stats.failed + ' (5xx: ' + stats.serverErrors + ', 4xx: ' + stats.clientErrors + ', no response: ' + stats.noResponse + ') | Slow (>3s): ' + stats.slow);
    lines.push('');
    const important = findings.filter((f) => f.severity === 'high' || f.severity === 'medium');
    lines.push(important.length ? 'ISSUES (most severe first)' : 'No high or medium severity issues found.');
    important.forEach((f, i) => {
      lines.push((i + 1) + '. [' + f.severity.toUpperCase() + '] ' + f.title);
      lines.push('   ' + f.detail);
      f.requestIds.slice(0, 5).forEach((id) => {
        const r = byId.get(id);
        const ids = r.correlation.map((c) => c.name + ': ' + c.value).join(', ');
        lines.push('   - ' + r.method + ' ' + redactUrl(r.url) + ' -> ' + (r.status || 'no response') + ' at ' + r.started.toISOString() + (ids ? ' | ' + ids : ''));
      });
      lines.push('   Next step: ' + f.hint);
    });
    lines.push('');
    lines.push('ENVIRONMENT');
    if (meta.browser) lines.push('Browser: ' + meta.browser);
    if (meta.userAgent) lines.push('User-Agent: ' + meta.userAgent);
    lines.push('Hosts: ' + stats.hosts.join(', '));
    lines.push('');
    lines.push('Secrets (tokens, cookies, API keys) are redacted in this summary.');
    return lines.join('\n');
  }

  // ---------- redaction ----------
  function redactUrl(url) {
    const u = safeUrl(url);
    if (!u) return url;
    let changed = false;
    for (const k of Array.from(u.searchParams.keys())) {
      if (SENSITIVE_KEY_RE.test(k)) { u.searchParams.set(k, 'REDACTED'); changed = true; }
    }
    return (changed ? u.toString() : url).replace(JWT_RE, 'REDACTED_JWT');
  }

  function redactJsonValue(v) {
    if (Array.isArray(v)) return v.map(redactJsonValue);
    if (v && typeof v === 'object') {
      const o = {};
      for (const [k, val] of Object.entries(v)) {
        o[k] = SENSITIVE_KEY_RE.test(k) && (typeof val !== 'object' || val === null) ? 'REDACTED' : redactJsonValue(val);
      }
      return o;
    }
    return v;
  }

  function redactText(text) {
    if (!text) return text;
    const j = tryJson(text);
    if (j) return JSON.stringify(redactJsonValue(j));
    // form-encoded bodies
    if (/^[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*$/.test(text.trim())) {
      return text.split('&').map((p) => {
        const [k] = p.split('=');
        return SENSITIVE_KEY_RE.test(decodeURIComponent(k || '')) ? k + '=REDACTED' : p;
      }).join('&').replace(JWT_RE, 'REDACTED_JWT');
    }
    return text.replace(JWT_RE, 'REDACTED_JWT');
  }

  function redactHeaders(list) {
    return (list || []).map((h) => SENSITIVE_HEADERS.includes(String(h.name).toLowerCase())
      ? { ...h, value: 'REDACTED' }
      : { ...h, value: String(h.value).replace(JWT_RE, 'REDACTED_JWT') });
  }

  function redactHar(har) {
    const copy = JSON.parse(JSON.stringify(har));
    for (const e of copy.log.entries || []) {
      const req = e.request || {};
      const res = e.response || {};
      req.url = redactUrl(req.url);
      req.headers = redactHeaders(req.headers);
      req.cookies = [];
      req.queryString = (req.queryString || []).map((q) => SENSITIVE_KEY_RE.test(q.name) ? { ...q, value: 'REDACTED' } : q);
      if (req.postData) {
        if (req.postData.text) req.postData.text = redactText(req.postData.text);
        if (req.postData.params) req.postData.params = req.postData.params.map((p) => SENSITIVE_KEY_RE.test(p.name) ? { ...p, value: 'REDACTED' } : p);
      }
      res.headers = redactHeaders(res.headers);
      res.cookies = [];
      if (res.content && res.content.text && res.content.encoding !== 'base64') res.content.text = redactText(res.content.text);
    }
    copy.log.comment = ((copy.log.comment || '') + ' Redacted by HAR Triage on ' + new Date().toISOString()).trim();
    return copy;
  }

  // ---------- cURL ----------
  function toCurl(r, { mask = true } = {}) {
    const q = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
    const parts = ['curl', q(mask ? redactUrl(r.url) : r.url)];
    if (r.method !== 'GET') parts.push('-X ' + r.method);
    for (const h of r.reqHeaders) {
      const n = String(h.name);
      if (n.startsWith(':') || /^(content-length|host|accept-encoding|connection)$/i.test(n)) continue;
      const v = mask && SENSITIVE_HEADERS.includes(n.toLowerCase()) ? 'REDACTED' : h.value;
      parts.push('-H ' + q(n + ': ' + v));
    }
    if (r.postData && r.postData.text) parts.push('--data-raw ' + q(mask ? redactText(r.postData.text) : r.postData.text));
    return parts.join(' \\\n  ');
  }

  const api = {
    analyze, escalationSummary, redactHar, redactUrl, redactText, toCurl, decodeJwt,
    prettyBytes, prettyMs, header, tryJson, SENSITIVE_HEADERS, SENSITIVE_KEY_RE
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.HarTriage = api;
})(typeof window !== 'undefined' ? window : globalThis);
