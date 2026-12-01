// Builds a realistic, fully fictional sample HAR (all domains use .example).
// A fictional scheduling app whose Zoom integration is failing.
(function (root) {
  const b64url = (obj) => {
    const s = JSON.stringify(obj);
    const b = typeof btoa === 'function' ? btoa(s) : Buffer.from(s).toString('base64');
    return b.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const start = Date.UTC(2026, 10, 30, 14, 2, 5);
  const startSec = Math.floor(start / 1000);
  const jwt = (iat, exp) => [
    b64url({ alg: 'RS256', typ: 'JWT', kid: 'demo-key-1' }),
    b64url({ iss: 'https://login.acme-scheduler.example/', sub: 'auth0|5f9c1d2e', aud: 'https://api.acme-scheduler.example', iat, exp, scope: 'openid profile appointments:read appointments:write' }),
    'ZGVtby1zaWduYXR1cmUtbm90LXJlYWw'
  ].join('.');
  const expiredJwt = jwt(startSec - 7200, startSec - 3600);
  const validJwt = jwt(startSec - 300, startSec + 3300);

  const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  const APP = 'https://app.acme-scheduler.example';
  const API = 'https://api.acme-scheduler.example';
  const H = (o) => Object.entries(o).map(([name, value]) => ({ name, value }));
  const entries = [];
  let clock = 0;

  function add(method, url, status, statusText, o = {}) {
    clock = o.offset != null ? o.offset : clock + 40;
    const t = Object.assign({ blocked: 2, dns: -1, connect: -1, ssl: -1, send: 0.3, wait: 85, receive: 4 }, o.timings);
    const total = Object.values(t).filter((v) => v > 0).reduce((a, b) => a + b, 0);
    const body = o.body || '';
    const size = o.size != null ? o.size : body.length;
    const q = [...new URL(url).searchParams].map(([name, value]) => ({ name, value }));
    const e = {
      pageref: 'page_1',
      startedDateTime: new Date(start + clock).toISOString(),
      time: Math.round(total * 100) / 100,
      request: { method, url, httpVersion: 'h2', headers: H(Object.assign({ 'User-Agent': UA, Accept: 'application/json, text/plain, */*' }, o.req)), queryString: q, cookies: [], headersSize: -1, bodySize: o.post ? o.post.text.length : 0 },
      response: {
        status, statusText, httpVersion: status ? 'h2' : '', headers: H(o.res || {}), cookies: [],
        content: Object.assign({ size, mimeType: o.mime || 'application/json' }, body ? { text: body } : {}),
        redirectURL: (o.res || {}).location || '', headersSize: -1, bodySize: status ? size : -1
      },
      cache: {}, timings: t, _resourceType: o.type || 'fetch'
    };
    if (o.post) e.request.postData = o.post;
    if (o.error) e.response._error = o.error;
    entries.push(e);
  }

  const api = { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': APP };
  const auth = { Authorization: 'Bearer ' + validJwt, Origin: APP };
  const J = JSON.stringify;

  add('GET', 'http://app.acme-scheduler.example/dashboard', 301, 'Moved Permanently', { offset: 0, mime: 'text/html', type: 'document', res: { location: APP + '/dashboard' }, timings: { dns: 18, connect: 22, wait: 31 } });
  add('GET', APP + '/dashboard', 200, 'OK', { mime: 'text/html', type: 'document', body: '<!doctype html><html><head><title>Dashboard - Acme Scheduler</title></head><body><div id=app></div></body></html>', res: { 'content-type': 'text/html', 'cache-control': 'no-cache' }, timings: { ssl: 35, connect: 48, wait: 120, receive: 12 } });
  add('GET', APP + '/assets/app.4f2a9c.js', 200, 'OK', { mime: 'application/javascript', type: 'script', size: 812345, res: { 'content-type': 'application/javascript', 'cache-control': 'max-age=31536000' }, timings: { wait: 40, receive: 210 } });
  add('GET', APP + '/assets/app.91bd2e.css', 200, 'OK', { mime: 'text/css', type: 'stylesheet', size: 48211, res: { 'content-type': 'text/css' }, timings: { wait: 38, receive: 15 } });
  add('GET', 'http://cdn.acme-scheduler.example/img/logo.png', 200, 'OK', { mime: 'image/png', type: 'image', size: 10422, res: { 'content-type': 'image/png' } });
  add('GET', APP + '/favicon.ico', 404, 'Not Found', { mime: 'text/html', type: 'other', body: 'Not Found', res: { 'content-type': 'text/html' } });
  add('POST', 'https://analytics.tracker.example/collect', 0, '', { mime: 'x-unknown', type: 'ping', error: 'net::ERR_BLOCKED_BY_CLIENT', timings: { wait: 0, receive: 0, send: 0 }, post: { mimeType: 'text/plain', text: '{"evt":"page_view"}' } });
  add('GET', API + '/v1/me', 200, 'OK', { req: auth, body: J({ id: 'usr_5f9c1d2e', name: 'Demo User', email: 'demo.user@example.com', plan: 'pro' }), res: Object.assign({}, api, { 'x-request-id': 'req_8KQ2mZ1aP0' }), timings: { ssl: 30, connect: 41 } });
  add('GET', API + '/v1/appointments?from=2026-11-30&to=2026-12-07', 200, 'OK', { req: auth, body: J({ data: [{ id: 'apt_1001', title: 'Intake call', start: '2026-12-01T15:00:00Z' }], total: 1 }), res: Object.assign({}, api, { 'x-request-id': 'req_Vt7cL3nQ9e', 'server-timing': 'db;dur=3870' }), timings: { wait: 4012, receive: 9 } });
  add('POST', API + '/v1/appointments', 503, 'Service Unavailable', {
    req: Object.assign({}, auth, { 'Content-Type': 'application/json' }),
    post: { mimeType: 'application/json', text: J({ title: 'Follow-up', start: '2026-12-02T16:00:00Z', integration: 'zoom', attendee_email: 'client@example.com' }) },
    body: J({ error: 'upstream_unavailable', message: 'Integration service did not respond (zoom-connector)' }),
    res: Object.assign({}, api, { 'x-request-id': 'req_Hx93kDpR2s', 'retry-after': '30' }), timings: { wait: 10007 }
  });
  add('GET', API + '/v1/integrations/zoom/status', 401, 'Unauthorized', {
    req: { Authorization: 'Bearer ' + expiredJwt, Origin: APP },
    body: J({ error: 'invalid_token', error_description: 'The access token expired' }),
    res: Object.assign({}, api, { 'x-request-id': 'req_Qa71nVb6Lm', 'www-authenticate': 'Bearer error="invalid_token", error_description="The access token expired"' })
  });
  add('GET', API + '/v1/notifications?limit=20', 429, 'Too Many Requests', { req: auth, body: J({ error: 'rate_limited' }), res: Object.assign({}, api, { 'retry-after': '12', 'x-ratelimit-remaining': '0', 'x-request-id': 'req_Ln4s0XcT8w' }) });
  add('OPTIONS', 'https://partner-api.calendarsync.example/v2/events', 403, 'Forbidden', { type: 'preflight', req: { Origin: APP, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'authorization,content-type' }, res: { 'content-type': 'text/plain' }, body: 'Forbidden' });
  add('POST', 'https://partner-api.calendarsync.example/v2/events', 0, '', { req: { Origin: APP, 'Content-Type': 'application/json' }, error: 'net::ERR_FAILED', post: { mimeType: 'application/json', text: '{"event_id":"apt_1001"}' }, timings: { wait: 0, receive: 0 } });
  add('GET', API + '/v1/reports/export?format=csv&api_key=sk_live_demo_51HxQ', 200, 'OK', { req: { Origin: APP }, mime: 'text/csv', size: 2621440, res: { 'content-type': 'text/csv', 'x-request-id': 'req_Zp20aRf1Ku' }, timings: { wait: 620, receive: 2380 } });

  root.SAMPLE_HAR = {
    log: {
      version: '1.2',
      creator: { name: 'WebInspector', version: '537.36' },
      browser: { name: 'Chrome', version: '131.0.0.0' },
      pages: [{ startedDateTime: entries[0].startedDateTime, id: 'page_1', title: APP + '/dashboard', pageTimings: { onContentLoad: 1840, onLoad: 2950 } }],
      entries
    }
  };
})(typeof window !== 'undefined' ? window : globalThis);
