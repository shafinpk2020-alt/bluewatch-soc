'use strict';

process.env.DB_FILE = ':memory:';
const test = require('node:test');
const assert = require('node:assert/strict');
const { parsePayload, toUtc, parseCsv } = require('../server/soc/parsers');
const { bursts } = require('../server/soc/rules');
const { compile } = require('../server/soc/query');
const intel = require('../server/soc/intel');
const geo = require('../server/soc/geo');
const { can } = require('../server/soc/permissions');
const db = require('../server/db');

const one = (type, line, options) => { const r = parsePayload(type, line, options); assert.deepEqual(r.errors, []); return r.records[0].record; };

test('timestamps from every supported format become UTC', () => {
  assert.equal(toUtc('10/Oct/2026:13:55:36 -0700'), '2026-10-10 20:55:36');
  assert.equal(toUtc('2026-12-20T10:00:00+05:30'), '2026-12-20 04:30:00');
  assert.equal(toUtc('2026-12-20T10:00:00.1234567Z'), '2026-12-20 10:00:00');
  assert.equal(toUtc('2026-12-20 10:00:00', { offsetMinutes: 330 }), '2026-12-20 04:30:00');
  assert.equal(toUtc('12/20/2026 12:04:05 AM'), '2026-12-20 00:04:05');
  assert.equal(toUtc('Dec 31 23:00:00', { now: Date.UTC(2026, 0, 2) }), '2025-12-31 23:00:00');
  for (const bad of ['2026-13-01 00:00:00', '2026-02-30 00:00:00', 'yesterday', '', null, '2999-01-01T00:00:00Z']) assert.equal(toUtc(bad), null, String(bad));
});

test('each log source is normalized', () => {
  const ssh = one('linux_auth', '2026-12-20T09:00:00Z web01 sshd[4]: Failed password for invalid user bob from 192.0.2.4 port 4422 ssh2');
  assert.deepEqual([ssh.category, ssh.outcome, ssh.username, ssh.src_ip, ssh.hostname], ['authentication', 'failure', 'bob', '192.0.2.4', 'web01']);
  const web = one('web_access', '192.0.2.9 - - [20/Dec/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 403 10 "-" "curl/8"', { hostname: 'web' });
  assert.deepEqual([web.outcome, web.http_status, web.url, web.hostname], ['denied', 403, '/admin', 'web']);
  const ufw = one('firewall', '2026-12-20T09:00:00Z fw kernel: [UFW BLOCK] IN=eth0 SRC=192.0.2.1 DST=10.0.0.1 LEN=44 PROTO=TCP SPT=4 DPT=22');
  assert.deepEqual([ufw.outcome, ufw.dst_port, ufw.protocol], ['denied', 22, 'tcp']);
  const winfw = one('firewall', '#Fields: date time\n2026-12-20 09:00:00 DROP TCP 192.0.2.1 10.0.0.1 50000 3389 52');
  assert.deepEqual([winfw.outcome, winfw.dst_port], ['denied', 3389]);
  const xml = one('windows_security', "<Event xmlns='x'><System><EventID>4625</EventID><TimeCreated SystemTime='2026-12-20T09:00:00.000Z'/><Computer>PC1</Computer></System><EventData><Data Name='TargetUserName'>a&amp;b</Data><Data Name='IpAddress'>::ffff:192.0.2.7</Data></EventData></Event>");
  assert.deepEqual([xml.outcome, xml.username, xml.src_ip, xml.event_code], ['failure', 'a&b', '192.0.2.7', '4625']);
  const csv = one('windows_security', 'Level,Date and Time,Source,Event ID,Task Category,Message\nInformation,12/20/2026 9:00:00 AM,Sec,4624,Logon,"An account was successfully logged on.\nAccount Name:\tSYSTEM\nAccount Name:\tasha\nSource Network Address:\t192.0.2.8"');
  assert.deepEqual([csv.outcome, csv.username, csv.src_ip], ['success', 'asha', '192.0.2.8']);
  const eve = one('network', '{"timestamp":"2026-12-20T09:00:00.000000+0000","event_type":"alert","src_ip":"10.0.0.2","dest_ip":"192.0.2.3","dest_port":80,"proto":"TCP","alert":{"signature":"X","severity":1}}');
  assert.deepEqual([eve.action, eve.severity, eve.dst_port], ['ids_alert', 'high', 80]);
  const app = one('application', '2026-12-20T09:00:00Z ERROR payments: declined user=bob from 192.0.2.4');
  assert.deepEqual([app.process_name, app.username, app.severity], ['payments', 'bob', 'medium']);
});

test('bad records are reported, not dropped silently', () => {
  const r = parsePayload('linux_auth', 'not syslog\n2026-12-20T09:00:00Z h sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2');
  assert.equal(r.received, 2); assert.equal(r.records.length, 1); assert.equal(r.errors[0].line, 1);
  assert.equal(parsePayload('authentication', [null, 5, { username: 'x' }]).errors.length, 3);
  assert.deepEqual(parseCsv('a,b\n"x, ""y""",2'), [{ a: 'x, "y"', b: '2' }]);
});

test('sliding windows find bursts and ignore slow activity', () => {
  const at = (m) => ({ event_time: new Date(Date.UTC(2026, 0, 1) + m * 60000).toISOString().slice(0, 19).replace('T', ' '), p: m });
  assert.equal(bursts([0, 1, 2, 3, 4].map(at), 10, 5).length, 1);
  assert.equal(bursts([0, 11, 22, 33, 44].map(at), 10, 2).length, 0);
  assert.equal(bursts([0, 1, 100, 101].map(at), 10, 2).length, 2);
  assert.equal(bursts([0, 1, 2].map((m) => ({ ...at(m), p: 1 })), 10, 2, { distinctBy: (e) => e.p }).length, 0);
  const many = Array.from({ length: 50000 }, () => at(0)), started = Date.now();
  assert.equal(bursts(many, 10, 5)[0].peak, 50000);
  assert.ok(Date.now() - started < 3000, 'window scan stays linear');
});

test('hunt queries compile to bound parameters only', () => {
  const evil = compile(`user:"x' OR 1=1 --" AND port>=22`);
  assert.ok(!evil.sql.includes('1=1 --')); assert.deepEqual(evil.params, ["x' OR 1=1 --", 22]);
  for (const bad of ['nope:1', '(user:a', 'user:a)', 'port:abc', 'AND', 'user>5', 'severity:huge']) assert.throws(() => compile(bad), { status: 422 }, bad);
  const add = db.prepare("INSERT INTO security_events (event_uid,event_time,source_type,category,action,outcome,severity,username,message,data_origin) VALUES (?,datetime('now'),'t','network','a',?,?,?,?,'simulated')");
  add.run('1', 'failure', 'low', 'ann', '100% done'); add.run('2', 'success', 'high', 'bob', 'plain');
  const count = (q) => { const c = compile(q); return db.prepare(`SELECT COUNT(*) n FROM security_events WHERE ${c.sql}`).get(...c.params).n; };
  assert.equal(count('user:ANN'), 1); assert.equal(count('user:a* OR user:bob'), 2); assert.equal(count('NOT user:ann'), 1);
  assert.equal(count('severity>=medium'), 1); assert.equal(count('"0% d"'), 1); assert.equal(count(''), 2); assert.equal(count('user:ann outcome:success'), 0); assert.equal(count('NOT country:US'), 2);
});

test('indicators are normalized and internal addresses are never public', () => {
  assert.equal(intel.detectType('192[.]0[.]2[.]1'), 'ip'); assert.equal(intel.normalize('domain', 'Evil[.]Example.'), 'evil.example');
  assert.equal(intel.detectType('d41d8cd98f00b204e9800998ecf8427e'), 'hash'); assert.equal(intel.detectType('hello world'), null);
  for (const ip of ['10.1.1.1', '192.168.1.1', '172.20.0.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '192.0.2.5', '203.0.113.9', '::1', 'fe80::1', 'fd00::1']) assert.equal(geo.isPublic(ip), false, ip);
  assert.equal(geo.isPublic('8.8.8.8'), true);
  assert.equal(geo.country('192.0.2.5', 'collected'), null, 'demo countries never reach collected events');
});

test('external lookups are skipped for non-public addresses and unset keys', async () => {
  const original = globalThis.fetch; let calls = 0;
  globalThis.fetch = async () => { calls += 1; throw new Error('should not be called'); };
  try { const r = await intel.lookup({ type: 'ip', value: '192.0.2.5' }); assert.equal(calls, 0); assert.ok(r.providers.every((p) => ['not_configured', 'skipped'].includes(p.status))); } finally { globalThis.fetch = original; }
});

test('feeds are parsed and failures are recorded', async () => {
  const ok = async () => new Response('# comment\n198.51.100.7\nnot-an-ip\n198.51.100.8 # note\n');
  assert.equal((await intel.syncFeed('feodo', null, ok)).added, 2);
  await assert.rejects(intel.syncFeed('feodo', null, async () => new Response('', { status: 500 })), { status: 502 });
  assert.match(intel.listFeeds().find((f) => f.feed_id === 'feodo').last_status, /failed/);
});

test('each analyst tier has the access it needs and no more', () => {
  assert.ok(can('l1_analyst', 'alert.triage') && !can('l1_analyst', 'incident.manage'));
  assert.ok(can('l2_analyst', 'playbook.run') && !can('l2_analyst', 'playbook.approve'));
  assert.ok(can('l3_analyst', 'rule.manage') && !can('l3_analyst', 'user.manage'));
  assert.ok(!can('viewer', 'alert.triage') && !can('nonsense', 'alert.triage') && can('admin', 'key.manage'));
});

test('provider answers become verdicts, keys go only to the provider, and results are cached', async () => {
  const config = require('../server/config'), saved = [config.abuseIpDbKey, config.otxKey, globalThis.fetch], seen = [];
  Object.assign(config, { abuseIpDbKey: 'abuse-test-key', otxKey: 'otx-test-key' });
  globalThis.fetch = async (url, options) => {
    seen.push([new URL(url).host, options.headers.Key || options.headers['X-OTX-API-KEY']]);
    return new Response(JSON.stringify(url.includes('abuseipdb') ? { data: { abuseConfidenceScore: 90, totalReports: 12, countryCode: 'NL' } } : { pulse_info: { count: 0, pulses: [] } }), { status: 200 });
  };
  try {
    const first = await intel.lookup({ type: 'ip', value: '8.8.4.4' });
    assert.equal(first.overall, 'malicious');
    assert.deepEqual(seen.sort(), [['api.abuseipdb.com', 'abuse-test-key'], ['otx.alienvault.com', 'otx-test-key']]);
    assert.ok((await intel.lookup({ type: 'ip', value: '8.8.4.4' })).providers.every((p) => p.cached));
    assert.equal(seen.length, 2);
    assert.ok(!JSON.stringify(first).includes('test-key'));
    globalThis.fetch = async () => new Response('', { status: 429 });
    assert.match((await intel.lookup({ type: 'ip', value: '8.8.4.4', refresh: true })).providers[0].note, /rate limit/);
  } finally { [config.abuseIpDbKey, config.otxKey, globalThis.fetch] = saved; }
});
