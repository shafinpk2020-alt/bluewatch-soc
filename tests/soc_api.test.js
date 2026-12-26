'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bluewatch-soc-'));
Object.assign(process.env, { DB_FILE: path.join(tempDir, 'test.sqlite'), SESSION_SECRET: 'bluewatch-integration-test-session-secret-0123456789', ABUSEIPDB_API_KEY: '', OTX_API_KEY: '', RATE_LIMIT_PER_MINUTE: '5000' });
const test = require('node:test');
const assert = require('node:assert/strict');
const db = require('../server/db');
const app = require('../server/index');
const playbooks = require('../server/soc/playbooks');
const { applyRetention } = require('../server/routes/soc');
const { hashPassword } = require('../server/utils/security');

let server, base;
const users = {};
async function call(user, method, url, body, headers = {}) {
  const res = await fetch(base + url, { method, redirect: 'manual', headers: { ...(user ? { Cookie: user.cookie, 'X-CSRF-Token': user.csrf } : {}), ...(body !== undefined && typeof body !== 'string' ? { 'Content-Type': 'application/json' } : {}), ...headers }, body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body) });
  const type = res.headers.get('content-type') || '';
  return { status: res.status, data: type.includes('json') ? await res.json() : await res.text(), cookie: res.headers.getSetCookie()[0]?.split(';')[0] };
}
async function signIn(username, password = 'Correct-Horse-2026') {
  const first = await call(null, 'GET', '/api/auth/csrf');
  const login = await call({ cookie: first.cookie, csrf: first.data.csrfToken }, 'POST', '/api/auth/login', { username, password });
  if (login.status !== 200) return { status: login.status };
  const me = await call({ cookie: login.cookie }, 'GET', '/api/auth/me');
  return { status: 200, cookie: login.cookie, csrf: me.data.csrfToken, id: me.data.admin_id, me: me.data };
}
const ok = async (promise) => { const r = await promise; assert.equal(r.status, 200, JSON.stringify(r.data).slice(0, 300)); return r.data; };
const text = (user, source, payload, qs = '') => call(user, 'POST', `/api/ingest/${source}${qs}`, payload, { 'Content-Type': 'text/plain' });
const stamp = (minutesAgo) => new Date(Date.now() - minutesAgo * 60000).toISOString();
const sshFail = (n, ip, user, start = 20) => Array.from({ length: n }, (_, i) => `${stamp(start - i * 0.2)} host-a sshd[1]: Failed password for ${user} from ${ip} port ${1000 + i} ssh2`).join('\n');

test.before(async () => {
  const hash = hashPassword('Correct-Horse-2026');
  for (const [name, role] of [['boss', 'admin'], ['lena1', 'l1_analyst'], ['luis2', 'l2_analyst'], ['lara3', 'l3_analyst'], ['vic', 'viewer']]) db.prepare('INSERT INTO admins (username,password_hash,role) VALUES (?,?,?)').run(name, hash, role);
  await new Promise((resolve) => { server = app.listen(0, '127.0.0.1', resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
  for (const name of ['boss', 'lena1', 'luis2', 'lara3', 'vic']) users[name] = await signIn(name);
});
test.after(async () => { await playbooks.idle(); server.closeAllConnections(); await new Promise((r) => server.close(r)); db.close(); fs.rmSync(tempDir, { recursive: true, force: true }); });

test('ingestion enforces authentication, role, CSRF and size', async () => {
  assert.equal((await text(null, 'linux_auth', 'x')).status, 401);
  assert.equal((await text(users.vic, 'linux_auth', 'x')).status, 403);
  assert.equal((await text(users.luis2, 'linux_auth', 'x')).status, 403);
  assert.equal((await text({ ...users.boss, csrf: 'bad' }, 'linux_auth', 'x')).status, 403);
  assert.equal((await call(null, 'POST', '/api/ingest/linux_auth', 'x', { 'X-API-Key': 'bw_wrong', 'Content-Type': 'text/plain' })).status, 401);
  assert.equal((await text(users.boss, 'nope', 'x')).status, 422);
  assert.equal((await text(users.boss, 'linux_auth', '')).status, 422);
  assert.equal((await text(users.boss, 'linux_auth', 'garbage')).status, 422);
  assert.equal((await text(users.boss, 'linux_auth', 'x'.repeat(6 * 1024 * 1024))).status, 413);
  assert.equal((await call(users.boss, 'POST', '/api/ingest/authentication', '{bad', { 'Content-Type': 'application/json' })).status, 400);
});

let alertId, incidentId;
test('collected logs flow from ingestion to a complete alert, a playbook and an incident', async () => {
  const key = (await ok(call(users.boss, 'POST', '/api/soc/admin/keys', { name: 'test agent' }))).key;
  const payload = sshFail(8, '198.51.100.9', 'root');
  const send = () => call(null, 'POST', '/api/ingest/linux_auth', payload, { 'X-API-Key': key, 'Content-Type': 'text/plain' });
  const first = await ok(send());
  assert.deepEqual([first.accepted, first.rejected, first.alerts_created], [8, 0, 1]);
  const again = await ok(send());
  assert.deepEqual([again.accepted, again.duplicates, again.alerts_created], [0, 8, 0]);
  await playbooks.idle();
  const list = await ok(call(users.vic, 'GET', '/api/soc/alerts?q=198.51.100.9'));
  assert.equal(list.total, 1);
  const alert = list.alerts[0];
  alertId = alert.alert_id; incidentId = alert.incident_id;
  for (const field of ['alert_uid', 'detected_at', 'src_ip', 'target_asset', 'category', 'severity', 'risk_score', 'rule_id']) assert.ok(alert[field], field);
  assert.equal(alert.data_origin, 'collected'); assert.equal(alert.status, 'new'); assert.equal(alert.acknowledged_at, null, 'automation does not count as acknowledgement');
  const detail = await ok(call(users.vic, 'GET', `/api/soc/alerts/${alertId}`));
  assert.equal(detail.events.length, 8); assert.ok(detail.rule.steps.length); assert.equal(detail.alert.evidence.failed_attempts, 8); assert.match(detail.disclaimer, /does not confirm/);
  assert.ok(incidentId, 'the playbook opened an incident');
});

test('more activity updates the open alert; a closed alert needs a fresh burst', async () => {
  await ok(text(users.boss, 'linux_auth', sshFail(3, '198.51.100.9', 'root', 12)));
  let list = await ok(call(users.vic, 'GET', '/api/soc/alerts?q=198.51.100.9&rule=BW-001'));
  assert.equal(list.total, 1); assert.equal(list.alerts[0].event_count, 11);
  assert.equal((await call(users.lena1, 'PATCH', `/api/soc/alerts/${alertId}`, { status: 'closed' })).status, 422, 'closing needs a classification');
  await ok(call(users.lena1, 'PATCH', `/api/soc/alerts/${alertId}`, { status: 'closed', classification: 'false_positive', closure_note: 'Expected test traffic' }));
  await ok(text(users.boss, 'linux_auth', sshFail(2, '198.51.100.9', 'root', 9)));
  list = await ok(call(users.vic, 'GET', '/api/soc/alerts?q=198.51.100.9&rule=BW-001'));
  assert.equal(list.total, 1, 'two more failures do not reopen or duplicate');
  await ok(text(users.boss, 'linux_auth', sshFail(6, '198.51.100.9', 'root', 6)));
  list = await ok(call(users.vic, 'GET', '/api/soc/alerts?q=198.51.100.9&rule=BW-001'));
  assert.equal(list.total, 2, 'a new burst opens a new alert');
  assert.equal((await ok(call(users.vic, 'GET', '/api/soc/reports/detection'))).metrics.false_positive_rate, 100);
});

test('incident lifecycle is enforced and role limits apply', async () => {
  const url = `/api/incidents/${incidentId}`;
  assert.equal((await call(users.vic, 'PATCH', url, { stage: 'triage' })).status, 403);
  assert.equal((await call(users.luis2, 'PATCH', url, { stage: 'remediation' })).status, 422, 'stages cannot be skipped');
  await ok(call(users.lena1, 'PATCH', url, { stage: 'triage', assignee_admin_id: users.lena1.id }));
  assert.equal((await call(users.lena1, 'PATCH', url, { priority: 'P4' })).status, 403);
  assert.equal((await call(users.luis2, 'PATCH', url, { assignee_admin_id: users.lena1.id, stage: 'investigation' })).status, 200);
  assert.equal((await call(users.luis2, 'PATCH', url, { assignee_admin_id: users.lara3.id })).status, 403);
  await ok(call(users.lara3, 'PATCH', url, { assignee_admin_id: users.luis2.id }));
  const event = (await ok(call(users.vic, 'GET', '/api/soc/events?q=src_ip:198.51.100.9'))).events[0];
  await ok(call(users.luis2, 'POST', `${url}/evidence`, { kind: 'event', reference: String(event.event_id), description: 'First failure' }));
  for (const stage of ['containment', 'remediation']) await ok(call(users.luis2, 'PATCH', url, { stage }));
  assert.equal((await call(users.luis2, 'PATCH', url, { stage: 'resolved' })).status, 422, 'resolution needs a note');
  await ok(call(users.luis2, 'PATCH', url, { stage: 'resolved', resolution_note: 'Source blocked upstream', root_cause: 'Exposed SSH' }));
  await ok(call(users.luis2, 'PATCH', url, { stage: 'closed' }));
  const d = await ok(call(users.vic, 'GET', url));
  assert.deepEqual([d.incident.stage, d.incident.status], ['closed', 'closed']);
  assert.equal(d.evidence[0].snapshot.event_uid, event.event_uid); assert.ok(d.history.length >= 6); assert.ok(d.notes.length >= 6);
  assert.equal((await ok(call(users.vic, 'GET', '/api/soc/reports/incidents'))).metrics.mttr_sample, 1);
});

test('disruptive playbook steps always wait for an authorized person', async () => {
  const blocked = () => db.prepare("SELECT COUNT(*) n FROM blocked_ips WHERE source_ip='198.51.100.9' AND active=1").get().n;
  assert.equal(blocked(), 0);
  const waiting = (await ok(call(users.vic, 'GET', '/api/soc/playbooks'))).waiting;
  const step = waiting.find((r) => r.alert_id === alertId).steps.find((s) => s.status === 'awaiting_approval');
  assert.equal(step.action, 'block_ip');
  assert.equal((await call(users.luis2, 'POST', `/api/soc/playbooks/steps/${step.step_id}/decision`, { approve: true })).status, 403);
  const both = await Promise.all([1, 2].map(() => call(users.lara3, 'POST', `/api/soc/playbooks/steps/${step.step_id}/decision`, { approve: true })));
  assert.deepEqual(both.map((r) => r.status).sort(), [200, 409], 'a step runs once');
  assert.equal(blocked(), 1);
  const run = (await ok(call(users.luis2, 'POST', '/api/soc/playbooks/PB-CONTAIN-HOST/run', { alert_id: alertId }))).run;
  await ok(call(users.lara3, 'POST', `/api/soc/playbooks/steps/${run.steps.find((s) => s.requires_approval).step_id}/decision`, { approve: true }));
  const done = db.prepare("SELECT status,output FROM playbook_run_steps WHERE run_id=? AND action='isolate_endpoint'").get(run.run_id);
  assert.equal(done.status, 'not_executed'); assert.match(done.output, /no EDR is connected/);
});

test('IOC management matches stored history', async () => {
  assert.equal((await call(users.lena1, 'POST', '/api/soc/intel/iocs', { values: '192.0.2.77' })).status, 403);
  await ok(call(users.boss, 'POST', '/api/ingest/network', [{ timestamp: stamp(5), src_ip: '10.0.0.8', dst_ip: '192.0.2.77', dst_port: 443, outcome: 'allowed', hostname: 'pc-9' }]));
  const added = await ok(call(users.luis2, 'POST', '/api/soc/intel/iocs', { values: '192.0.2[.]77 nonsense!', threat_type: 'c2' }));
  assert.deepEqual([added.added, added.invalid, added.matches], [1, 1, 1]);
  const look = await ok(call(users.luis2, 'POST', '/api/soc/intel/lookup', { value: '192.0.2.77' }));
  assert.equal(look.overall, 'known_ioc'); assert.ok(look.providers.every((p) => p.status === 'not_configured'));
});

test('hunting, pivots, saved queries and history', async () => {
  const r = await ok(call(users.vic, 'POST', '/api/soc/hunt/search', { query: 'category:authentication outcome:failure ip:198.51.100.9', group_by: 'username', hours: 24 }));
  assert.equal(r.total, 19); assert.equal(r.groups[0].value, 'root');
  assert.equal((await call(users.vic, 'POST', '/api/soc/hunt/search', { query: 'drop:table' })).status, 422);
  assert.equal((await call(users.vic, 'POST', '/api/soc/hunt/search', { query: '*', group_by: 'raw; DROP TABLE admins' })).status, 422);
  const pivot = await ok(call(users.vic, 'GET', '/api/soc/hunt/pivot?type=ip&value=198.51.100.9'));
  assert.equal(pivot.total, 19); assert.ok(pivot.alerts.length >= 2); assert.equal(pivot.incidents.length >= 1, true);
  assert.equal((await call(users.vic, 'POST', '/api/soc/hunt/saved', { name: 'abc', query: '*' })).status, 403);
  await ok(call(users.luis2, 'POST', '/api/soc/hunt/saved', { name: 'SSH failures', query: 'process:sshd outcome:failure' }));
  const saved = await ok(call(users.vic, 'GET', '/api/soc/hunt/saved'));
  assert.equal(saved.queries.length, 1); assert.ok(saved.history.length >= 1);
  assert.equal((await ok(call(users.vic, 'GET', '/api/soc/hunt/discover'))).leads.length, 5);
});

test('rules are validated, permissioned and take effect', async () => {
  assert.equal((await call(users.luis2, 'PATCH', '/api/soc/rules/BW-001', { enabled: false })).status, 403);
  assert.equal((await call(users.lara3, 'PATCH', '/api/soc/rules/BW-001', { params: { threshold: 1 } })).status, 422);
  assert.equal((await call(users.lara3, 'PATCH', '/api/soc/rules/BW-001', { params: { constructor: 5 } })).status, 422);
  await ok(call(users.lara3, 'PATCH', '/api/soc/rules/BW-001', { enabled: false }));
  assert.equal((await ok(text(users.boss, 'linux_auth', sshFail(9, '192.0.2.50', 'amy')))).alerts_created, 0);
  const m = await ok(call(users.vic, 'GET', '/api/soc/mitre'));
  assert.equal(m.tactics.length, 15); assert.equal(m.techniques.find((t) => t.id === 'T1190').status, 'covered');
  await ok(call(users.lara3, 'PATCH', '/api/soc/rules/BW-001', { enabled: true }));
  assert.equal((await ok(call(users.lena1, 'POST', '/api/soc/rules/scan', { days: 1 }))).created.length, 1);
});

test('endpoint status only comes from agent heartbeats', async () => {
  const key = (await ok(call(users.boss, 'POST', '/api/soc/admin/keys', { name: 'agent two' }))).key;
  assert.equal((await call(users.boss, 'POST', '/api/ingest/heartbeat', { hostname: 'fake' })).status, 403);
  const beat = await call(null, 'POST', '/api/ingest/heartbeat', { hostname: 'laptop-1', os: 'TestOS', ip_address: '10.0.0.4', agent_version: '1', metrics: { memory_used_percent: 40, evil: 1 } }, { 'X-API-Key': key });
  assert.equal(beat.status, 200);
  const list = (await ok(call(users.vic, 'GET', '/api/soc/endpoints'))).endpoints;
  assert.equal(list.find((e) => e.hostname === 'laptop-1').status, 'online'); assert.equal(list.find((e) => e.hostname === 'host-a').status, 'no_agent');
  db.prepare("UPDATE endpoints SET last_heartbeat=datetime('now','-10 minutes') WHERE hostname='laptop-1'").run();
  assert.equal((await ok(call(users.vic, 'GET', '/api/soc/endpoints'))).endpoints.find((e) => e.hostname === 'laptop-1').status, 'offline');
  const id = (await ok(call(users.boss, 'GET', '/api/soc/admin/keys'))).keys.find((k) => k.name === 'agent two').key_id;
  await ok(call(users.boss, 'DELETE', `/api/soc/admin/keys/${id}`));
  assert.equal((await call(null, 'POST', '/api/ingest/heartbeat', { hostname: 'laptop-1' }, { 'X-API-Key': key })).status, 401);
});

test('live stream delivers new alerts', async () => {
  const controller = new AbortController();
  const res = await fetch(`${base}/api/soc/stream`, { headers: { Cookie: users.vic.cookie }, signal: controller.signal });
  assert.match(res.headers.get('content-type'), /event-stream/);
  await ok(text(users.boss, 'linux_auth', sshFail(6, '192.0.2.51', 'zed')));
  const reader = res.body.getReader(), decoder = new TextDecoder(); let seen = '';
  while (!/event: alert/.test(seen)) seen += decoder.decode((await reader.read()).value);
  assert.match(seen, /event: events/); controller.abort();
  assert.equal((await call(null, 'GET', '/api/soc/stream')).status, 401);
});

test('reports export with period and scope, and demo data stays separate', async () => {
  const before = db.prepare("SELECT COUNT(*) n FROM security_events WHERE data_origin='collected'").get().n;
  assert.equal((await call(users.lara3, 'POST', '/api/soc/admin/demo', { action: 'load' })).status, 403);
  await ok(call(users.boss, 'POST', '/api/soc/admin/demo', { action: 'load' })); await playbooks.idle();
  assert.equal((await call(users.boss, 'POST', '/api/soc/admin/demo', { action: 'load' })).status, 409);
  const fired = new Set(db.prepare("SELECT DISTINCT rule_id FROM detection_alerts WHERE data_origin='simulated'").all().map((r) => r.rule_id));
  for (let i = 1; i <= 16; i += 1) assert.ok(fired.has(`BW-${String(i).padStart(3, '0')}`), `rule ${i} fires on the demo dataset`);
  const collected = await ok(call(users.vic, 'GET', '/api/soc/reports/weekly?origin=collected'));
  assert.equal(collected.events.simulated, 0); assert.equal(collected.scope, 'Collected data only');
  for (const type of ['daily', 'weekly', 'incidents', 'critical', 'detection', 'workload']) {
    assert.match((await ok(call(users.vic, 'GET', `/api/soc/reports/${type}?format=csv`))), /Period \(UTC\)/);
    assert.match((await ok(call(users.vic, 'GET', `/api/soc/reports/${type}?format=pdf`))), /^%PDF/);
  }
  const summary = await ok(call(users.vic, 'GET', '/api/soc/summary?origin=simulated'));
  assert.ok(summary.alerts.open >= 16 && summary.geography.countries.length); assert.equal(summary.events.collected, 0);
  await ok(call(users.boss, 'POST', '/api/soc/admin/demo', { action: 'clear' }));
  assert.equal(db.prepare("SELECT COUNT(*) n FROM security_events WHERE data_origin='simulated'").get().n, 0);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM security_events WHERE data_origin='collected'").get().n >= before, true);
});

test('legacy and unified alerts stay in step', async () => {
  for (let i = 0; i < 5; i += 1) await ok(call(users.boss, 'POST', '/api/events', { username: 'olduser', source_ip: '192.0.2.99', outcome: 'failure' }));
  await ok(call(users.boss, 'POST', '/api/threats/scan', {}));
  const legacy = (await ok(call(users.boss, 'GET', '/api/alerts?q=olduser'))).alerts[0];
  const mirror = (await ok(call(users.boss, 'GET', '/api/soc/alerts?q=olduser&rule=BW-000'))).alerts[0];
  assert.equal(mirror.legacy_alert_id, legacy.alert_id); assert.equal(mirror.data_origin, 'simulated');
  await ok(call(users.boss, 'PATCH', `/api/soc/alerts/${mirror.alert_id}`, { status: 'closed', classification: 'benign', closure_note: 'Simulator run' }));
  assert.equal((await ok(call(users.boss, 'GET', '/api/alerts?q=olduser'))).alerts[0].status, 'resolved');
  await ok(call(users.boss, 'POST', `/api/alerts/${legacy.alert_id}/status`, { status: 'new' }));
  assert.equal((await ok(call(users.boss, 'GET', `/api/soc/alerts/${mirror.alert_id}`))).alert.status, 'new');
});

test('console sign-ins are collected, disabling a user ends the session, and retention keeps evidence', async () => {
  assert.equal((await signIn('vic', 'wrong-password-here')).status, 401);
  assert.ok((await ok(call(users.boss, 'GET', '/api/soc/events?q=host:bluewatch-console%20outcome:failure%20user:vic'))).total >= 1);
  await ok(call(users.boss, 'PATCH', `/api/users/${users.vic.id}`, { active: false }));
  assert.equal((await call(users.vic, 'GET', '/api/soc/summary')).status, 401);
  assert.ok((await ok(call(users.lara3, 'GET', '/api/soc/admin/audit?q=user.update'))).total >= 1);
  assert.equal((await call(users.luis2, 'GET', '/api/soc/admin/audit')).status, 403);
  await ok(call(users.boss, 'POST', '/api/ingest/application', [{ timestamp: stamp(60 * 24 * 40), message: 'old' }]));
  const linked = db.prepare('SELECT COUNT(DISTINCT event_id) n FROM alert_events').get().n;
  assert.equal(applyRetention(), 0, 'retention is off by default');
  await ok(call(users.boss, 'POST', '/api/soc/admin/retention', { days: 30 }));
  assert.equal(applyRetention(), 1); assert.equal(db.prepare('SELECT COUNT(DISTINCT event_id) n FROM alert_events').get().n, linked);
});

test('network summary counts only network records and honours the origin filter', async () => {
  const row = (dst_port, action) => JSON.stringify({ timestamp: stamp(5), src_ip: '10.77.0.5', dst_ip: '10.77.0.9', dst_port, protocol: 'tcp', action, bytes_out: 1000 });
  await ok(text(users.boss, 'network', [row(443, 'allow'), row(22, 'deny')].join('\n'), '?origin=simulated'));
  const mine = (d) => d.sources.find((s) => s.value === '10.77.0.5');
  const all = await ok(call(users.boss, 'GET', '/api/soc/network?hours=24'));
  assert.deepEqual([mine(all).events, mine(all).denied, mine(all).bytes], [2, 1, 2000]);
  assert.equal(mine(await ok(call(users.boss, 'GET', '/api/soc/network?hours=24&origin=collected'))), undefined);
  assert.equal((await call(null, 'GET', '/api/soc/network')).status, 401);
  assert.equal((await call(users.boss, 'GET', '/api/soc/network?hours=99999')).status, 422);
});
