'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bluewatch-test-'));
process.env.DB_FILE = path.join(tempDir, 'test.sqlite');
process.env.SESSION_SECRET = 'bluewatch-integration-test-session-secret-0123456789';

const db = require('../server/db');
const app = require('../server/index');
const { hashPassword } = require('../server/utils/security');

let server;
let baseUrl;

function extractCookie(res) {
  const raw = res.headers.getSetCookie?.() || [];
  if (!raw.length) return '';
  return raw[0].split(';')[0];
}

async function api(method, urlPath, { body, cookie, csrf } = {}) {
  const headers = { Accept: 'application/json' };
  if (cookie) headers.Cookie = cookie;
  if (csrf) headers['X-CSRF-Token'] = csrf;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    redirect: 'manual'
  });
  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await res.json() : await res.text();
  return { status: res.status, headers: res.headers, data, cookie: extractCookie(res) };
}

test.before(async () => {
  db.prepare('INSERT INTO admins (username, password_hash, role, display_name, active) VALUES (?,?,?,?,1)')
    .run('socadmin', hashPassword('AdminPassw0rd!2026'), 'admin', 'SOC Admin');
  db.prepare('INSERT INTO admins (username, password_hash, role, display_name, active) VALUES (?,?,?,?,1)')
    .run('socviewer', hashPassword('ViewerPassw0rd!2026'), 'viewer', 'SOC Viewer');

  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
  db.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

async function signIn(username, password) {
  const csrfRes = await api('GET', '/api/auth/csrf');
  const csrf = csrfRes.data.csrfToken;
  const cookie = csrfRes.cookie;
  const loginRes = await api('POST', '/api/auth/login', {
    cookie,
    csrf,
    body: { username, password }
  });
  assert.equal(loginRes.status, 200);
  const authCookie = loginRes.cookie || cookie;
  const meRes = await api('GET', '/api/auth/me', { cookie: authCookie });
  assert.equal(meRes.status, 200);
  return { cookie: authCookie, csrf: meRes.data.csrfToken, me: meRes.data };
}

test('unauthenticated API requests are rejected with 401', async () => {
  const res = await api('GET', '/api/dashboard');
  assert.equal(res.status, 401);
});

test('full SOC workflow: events, Python analyzer scan, alerts, incidents, intel, search, reports, exports', async () => {
  const { cookie, csrf, me } = await signIn('socadmin', 'AdminPassw0rd!2026');
  assert.equal(me.role, 'admin');

  // Record 5 failed logins for the same user & IP
  for (let i = 0; i < 5; i += 1) {
    const ev = await api('POST', '/api/events', {
      cookie,
      csrf,
      body: { username: 'target-user', source_ip: '192.0.2.99', outcome: 'failure' }
    });
    assert.equal(ev.status, 200);
  }

  // Run Python analyzer scan
  const scan = await api('POST', '/api/threats/scan', { cookie, csrf, body: {} });
  assert.equal(scan.status, 200);
  assert.equal(scan.data.data_origin, 'python_analyzer');

  // Verify alerts created and visible
  const alertsRes = await api('GET', '/api/alerts?q=target-user', { cookie });
  assert.equal(alertsRes.status, 200);
  assert.equal(alertsRes.data.alerts.length, 1);
  const alertId = alertsRes.data.alerts[0].alert_id;

  // Acknowledge alert
  const ack = await api('POST', `/api/alerts/${alertId}/status`, {
    cookie,
    csrf,
    body: { status: 'reviewing' }
  });
  assert.equal(ack.status, 200);

  // Escalate alert to incident, add note, update status to investigating then resolved
  const incCreate = await api('POST', '/api/incidents', {
    cookie,
    csrf,
    body: { alert_id: alertId }
  });
  assert.equal(incCreate.status, 200);
  const incidentId = incCreate.data.incident_id;

  const incNote = await api('POST', `/api/incidents/${incidentId}/notes`, {
    cookie,
    csrf,
    body: { body: 'Confirmed repeated brute-force attempts from documentation IP.' }
  });
  assert.equal(incNote.status, 200);

  const incPatch = await api('PATCH', `/api/incidents/${incidentId}`, {
    cookie,
    csrf,
    body: { status: 'resolved', resolution_note: 'Blocked IP in local console and closed incident.' }
  });
  assert.equal(incPatch.status, 200);

  // Block and inspect IP
  const blk = await api('POST', '/api/intel/block', {
    cookie,
    csrf,
    body: { source_ip: '192.0.2.99', reason: 'Brute-force source during test' }
  });
  assert.equal(blk.status, 200);

  const ipDetail = await api('GET', '/api/intel/192.0.2.99', { cookie });
  assert.equal(ipDetail.status, 200);
  assert.equal(ipDetail.data.summary.failures, 5);
  assert.equal(ipDetail.data.block.active, 1);

  // Global search
  const search = await api('GET', '/api/search?q=192.0.2.99', { cookie });
  assert.equal(search.status, 200);
  assert.ok(search.data.events.length >= 1);
  assert.ok(search.data.alerts.length >= 1);
  assert.ok(search.data.incidents.length >= 1);

  // Dashboard, Network, Notifications, System, Reports, Exports
  const dash = await api('GET', '/api/dashboard', { cookie });
  assert.equal(dash.status, 200);
  assert.equal(dash.data.soc.blocked_ips, 1);

  const net = await api('GET', '/api/network?hours=24', { cookie });
  assert.equal(net.status, 200);
  assert.equal(net.data.summary.failures, 5);

  const notif = await api('GET', '/api/notifications', { cookie });
  assert.equal(notif.status, 200);

  const sys = await api('GET', '/api/system', { cookie });
  assert.equal(sys.status, 200);
  assert.equal(sys.data.status, 'operational');

  const rep = await api('GET', '/api/reports?days=1', { cookie });
  assert.equal(rep.status, 200);
  assert.equal(rep.data.events.failures, 5);

  const csvRes = await api('GET', '/export.csv?days=1&dataset=summary', { cookie });
  assert.equal(csvRes.status, 200);
  assert.match(csvRes.data, /total_events/);

  const pdfRes = await api('GET', '/export.pdf?days=1&dataset=summary', { cookie });
  assert.equal(pdfRes.status, 200);
  assert.match(pdfRes.data, /^%PDF-1\.4/);
});

test('RBAC blocks viewer from mutations and user management', async () => {
  const { cookie, csrf } = await signIn('socviewer', 'ViewerPassw0rd!2026');

  const dash = await api('GET', '/api/dashboard', { cookie });
  assert.equal(dash.status, 200);

  const evMutate = await api('POST', '/api/events', {
    cookie,
    csrf,
    body: { username: 'x', source_ip: '192.0.2.1', outcome: 'failure' }
  });
  assert.equal(evMutate.status, 403);

  const usersList = await api('GET', '/api/users', { cookie });
  assert.equal(usersList.status, 403);

  const settingsMutate = await api('POST', '/api/settings', {
    cookie,
    csrf,
    body: { threshold: 10, window_minutes: 10 }
  });
  assert.equal(settingsMutate.status, 403);
});

test('static SOC frontend assets and CSP headers serve cleanly', async () => {
  const { cookie } = await signIn('socadmin', 'AdminPassw0rd!2026');
  const paths = [
    '/',
    '/login.html',
    '/css/styles.css',
    '/js/app.js',
    '/js/router.js',
    '/js/charts.js',
    '/js/ui.js',
    '/js/views/dashboard.js',
    '/js/views/events.js',
    '/js/views/threats.js',
    '/js/views/incidents.js',
    '/js/views/network.js',
    '/js/views/intel.js',
    '/js/views/alerts.js',
    '/js/views/reports.js',
    '/js/views/system.js',
    '/js/views/users.js',
    '/js/views/settings.js'
  ];
  for (const p of paths) {
    const res = await api('GET', p, { cookie });
    if (p === '/login.html') {
      assert.equal(res.status, 302);
    } else {
      assert.equal(res.status, 200, `Expected 200 for ${p}`);
      assert.ok(res.headers.get('content-security-policy'), `Expected CSP header for ${p}`);
    }
  }
});

test('malformed JSON returns 400 and CSV export neutralizes leading-space formula injection', async () => {
  const { cookie, csrf } = await signIn('socadmin', 'AdminPassw0rd!2026');
  const badRes = await fetch(`${baseUrl}/api/events`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrf },
    body: '{invalid-json'
  });
  assert.equal(badRes.status, 400);

  const inc = await api('POST', '/api/incidents', {
    cookie,
    csrf,
    body: { title: 'Formula test case', severity: 'low', description: 'CSV test' }
  });
  assert.equal(inc.status, 200);
  const patchRes = await api('PATCH', `/api/incidents/${inc.data.incident_id}`, {
    cookie,
    csrf,
    body: { status: 'resolved', resolution_note: ' =CMD|calc' }
  });
  assert.equal(patchRes.status, 200);

  const csvRes = await api('GET', '/export.csv?days=1&dataset=incidents', { cookie });
  assert.equal(csvRes.status, 200);
  assert.match(csvRes.data, /"'=CMD\|calc"/);
});
