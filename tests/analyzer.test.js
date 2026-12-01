// Run with: node --test
const test = require('node:test');
const assert = require('node:assert');
const H = require('../analyzer.js');

require('../sample-data.js'); // sets globalThis.SAMPLE_HAR
const har = globalThis.SAMPLE_HAR;
const result = H.analyze(har);
const titles = result.findings.map((f) => f.title);

test('counts requests and failures', () => {
  assert.strictEqual(result.stats.total, 15);
  assert.strictEqual(result.stats.serverErrors, 1);
  assert.strictEqual(result.stats.noResponse, 2);
});

test('flags the 503 as high severity with its request ID', () => {
  const f = result.findings.find((x) => x.title.startsWith('503'));
  assert.ok(f);
  assert.strictEqual(f.severity, 'high');
  assert.match(H.escalationSummary(result), /req_Hx93kDpR2s/);
});

test('detects an expired JWT behind the 401', () => {
  const f = result.findings.find((x) => x.title === '401 Unauthorized');
  assert.match(f.detail, /expired \d+ min before/);
});

test('links the failed POST to the rejected CORS preflight', () => {
  assert.ok(titles.includes('Request blocked by CORS (preflight rejected)'));
  assert.ok(titles.some((t) => t.startsWith('CORS preflight failed')));
});

test('finds mixed content, secrets in URL, rate limit and slow requests', () => {
  assert.ok(titles.includes('Insecure HTTP request on an HTTPS page'));
  assert.ok(titles.includes('Credentials in the URL'));
  assert.ok(titles.includes('429 Rate limited'));
  assert.ok(titles.some((t) => t.startsWith('Slow request')));
});

test('ad-blocked analytics is low severity, not an outage', () => {
  const f = result.findings.find((x) => x.title === 'Blocked by a browser extension');
  assert.strictEqual(f.severity, 'low');
});

test('redacted HAR contains no tokens or API keys', () => {
  const red = JSON.stringify(H.redactHar(har));
  assert.ok(!/eyJ[A-Za-z0-9_-]{5,}\.eyJ/.test(red), 'JWT leaked');
  assert.ok(!red.includes('sk_live'), 'API key leaked');
  assert.ok(!red.includes('Bearer ey'), 'Bearer token leaked');
});

test('escalation summary never includes secrets', () => {
  const s = H.escalationSummary(result);
  assert.ok(!s.includes('sk_live'));
  assert.ok(!/eyJ[A-Za-z0-9_-]{5,}\.eyJ/.test(s));
});

test('rejects files that are not HAR', () => {
  assert.throws(() => H.analyze({ foo: 1 }), /HAR/);
});
