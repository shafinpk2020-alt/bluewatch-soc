'use strict';

const express = require('express');
const db = require('../db');
const bus = require('../soc/bus');
const engine = require('../soc/engine');
const attack = require('../soc/attack');
const demo = require('../soc/demo');
const endpoints = require('../soc/endpoints');
const intel = require('../soc/intel');
const metrics = require('../soc/metrics');
const playbooks = require('../soc/playbooks');
const query = require('../soc/query');
const geo = require('../soc/geo');
const incidents = require('../soc/incidents');
const { can } = require('../soc/permissions');
const { createKey } = require('./ingest');
const { buildPdf } = require('../utils/pdf');
const { requireAdmin, requirePermission: need, checkCsrf } = require('../middleware/auth');
const { rateLimit } = require('../middleware/rate_limit');
const { audit } = require('../utils/audit');
const v = require('../utils/validate');

const router = express.Router();
router.use(requireAdmin);
const me = (req) => Number(req.session.adminId);
const origin = (req) => v.oneOf(req.query.origin === 'all' ? '' : req.query.origin, 'Origin', metrics.ORIGINS, '');
const hoursOf = (req, fallback = 24) => v.integer(req.query.hours, 'Hours', 1, 24 * 400, fallback);
const write = (permission) => [checkCsrf, need(permission)];

/* ---------- Command center and live stream ---------- */
router.get('/summary', (req, res) => res.json(metrics.summary({ hours: v.integer(req.query.hours, 'Hours', 1, 720, 24), origin: origin(req) })));

router.get('/network', (req, res) => res.json(metrics.network({ hours: v.integer(req.query.hours, 'Hours', 1, 720, 24), origin: origin(req) })));

let streams = 0;
router.get('/stream', (req, res) => {
  if (streams >= 100) return res.status(503).json({ error: 'Too many live connections.' });
  streams += 1;
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders();
  const adminId = me(req);
  const send = (type) => (data) => res.write(`event: ${type}\ndata: ${JSON.stringify(data)}\n\n`);
  const handlers = { events: send('events'), alert: send('alert'), incident: send('incident'), playbook: send('playbook'), notification: (n) => { if (n.admin_ids.includes(adminId)) send('notification')({ title: n.title, severity: n.severity, link: n.link }); } };
  for (const [name, handler] of Object.entries(handlers)) bus.on(name, handler);
  send('ready')({ at: new Date().toISOString() });
  // Each heartbeat re-checks the account, so a disabled user or ended session stops receiving data.
  const beat = setInterval(() => {
    const ok = db.prepare('SELECT 1 FROM admins WHERE admin_id=? AND active=1').get(adminId) && db.prepare('SELECT 1 FROM sessions WHERE admin_id=? AND expires_at>? LIMIT 1').get(adminId, Date.now());
    if (ok) res.write(': keep-alive\n\n'); else res.end();
  }, 20000);
  beat.unref();
  res.on('close', () => { streams -= 1; clearInterval(beat); for (const [name, handler] of Object.entries(handlers)) bus.off(name, handler); });
});

/* ---------- Unified log search ---------- */
const EVENT_LIST = 'event_id,event_uid,event_time,ingested_at,source_type,category,action,outcome,severity,src_ip,src_port,dst_ip,dst_port,protocol,username,hostname,process_name,command_line,file_path,domain,url,http_status,bytes_out,country,message,data_origin';
function search(req, text, hours, o = origin(req)) {
  const compiled = query.compile(text);
  const where = `${compiled.sql} AND event_time>=datetime('now',?)${o ? ' AND data_origin=?' : ''}`;
  return { where, params: [...compiled.params, `-${hours} hours`, ...(o ? [o] : [])] };
}
router.get('/events', (req, res) => {
  const hours = hoursOf(req, 168), page = v.integer(req.query.page, 'Page', 1, 100000, 1), limit = v.integer(req.query.limit, 'Limit', 1, 200, 50);
  const { where, params } = search(req, req.query.q, hours);
  const total = db.prepare(`SELECT COUNT(*) n FROM security_events WHERE ${where}`).get(...params).n;
  res.json({ total, page, pages: Math.max(1, Math.ceil(total / limit)), limit, hours, events: db.prepare(`SELECT ${EVENT_LIST} FROM security_events WHERE ${where} ORDER BY event_time ${req.query.dir === 'asc' ? 'ASC' : 'DESC'}, event_id DESC LIMIT ? OFFSET ?`).all(...params, limit, (page - 1) * limit) });
});
router.get('/events/:id', (req, res) => {
  const event = db.prepare('SELECT * FROM security_events WHERE event_id=?').get(v.id(req.params.id, 'Event')) || v.fail('Event not found.', 404);
  const alerts = db.prepare('SELECT d.alert_id,d.alert_uid,d.title,d.severity,d.status FROM alert_events ae JOIN detection_alerts d ON d.alert_id=ae.alert_id WHERE ae.event_id=?').all(event.event_id);
  const nearby = db.prepare(`SELECT ${EVENT_LIST} FROM security_events WHERE event_id<>? AND data_origin=? AND ((src_ip IS NOT NULL AND src_ip=?) OR (hostname IS NOT NULL AND hostname=? AND username IS ?)) AND event_time BETWEEN datetime(?,'-30 minutes') AND datetime(?,'+30 minutes') ORDER BY event_time LIMIT 30`)
    .all(event.event_id, event.data_origin, event.src_ip, event.hostname, event.username, event.event_time, event.event_time);
  res.json({ event, alerts, nearby });
});

/* ---------- Alerts ---------- */
const ALERT = "d.*, a.username assignee, a.display_name assignee_name, (SELECT MAX(incident_id) FROM incident_alerts x WHERE x.alert_id=d.alert_id) incident_id";
const unpack = (d) => ({ ...d, risk_factors: v.json(d.risk_factors, []), evidence: v.json(d.evidence, {}), techniques: v.json(d.techniques, []).map(attack.nameOf) });
router.get('/alerts', (req, res) => {
  const where = ['1=1'], params = [];
  const add = (sql, ...values) => { where.push(sql); params.push(...values); };
  if (req.query.status === 'open') add("d.status<>'closed'"); else if (req.query.status) add('d.status=?', v.oneOf(req.query.status, 'Status', ['new', 'acknowledged', 'investigating', 'closed']));
  if (req.query.severity) add('d.severity=?', v.oneOf(req.query.severity, 'Severity', ['critical', 'high', 'medium', 'low']));
  if (req.query.tier) add('d.tier=?', v.oneOf(req.query.tier, 'Tier', ['L1', 'L2', 'L3']));
  if (req.query.rule) add('d.rule_id=?', String(req.query.rule));
  if (req.query.mine === '1') add('d.assignee_admin_id=?', me(req));
  if (req.query.technique) add('EXISTS(SELECT 1 FROM json_each(d.techniques) t WHERE t.value=? OR t.value LIKE ?)', String(req.query.technique), `${String(req.query.technique).replace(/[%_]/g, '')}.%`);
  if (origin(req)) add('d.data_origin=?', origin(req));
  const q = v.text(req.query.q, 'Search', { max: 100, optional: true });
  if (q) { const term = `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`; add("(d.title LIKE ? ESCAPE '\\' OR d.src_ip LIKE ? ESCAPE '\\' OR d.username LIKE ? ESCAPE '\\' OR d.hostname LIKE ? ESCAPE '\\' OR d.alert_uid LIKE ? ESCAPE '\\')", term, term, term, term, term); }
  const limit = v.integer(req.query.limit, 'Limit', 1, 200, 50), page = v.integer(req.query.page, 'Page', 1, 100000, 1);
  const sort = { risk: 'd.risk_score DESC, d.detected_at DESC', time: 'd.detected_at DESC, d.alert_id DESC' }[req.query.sort] || "CASE d.status WHEN 'closed' THEN 1 ELSE 0 END, d.risk_score DESC, d.alert_id DESC";
  const scope = origin(req) ? ` AND data_origin='${origin(req)}'` : ''; // origin() only returns whitelisted values
  const total = db.prepare(`SELECT COUNT(*) n FROM detection_alerts d WHERE ${where.join(' AND ')}`).get(...params).n;
  res.json({ total, page, pages: Math.max(1, Math.ceil(total / limit)), alerts: db.prepare(`SELECT ${ALERT} FROM detection_alerts d LEFT JOIN admins a ON a.admin_id=d.assignee_admin_id WHERE ${where.join(' AND ')} ORDER BY ${sort} LIMIT ? OFFSET ?`).all(...params, limit, (page - 1) * limit).map(unpack),
    counts: { severity: db.prepare(`SELECT severity, COUNT(*) n FROM detection_alerts WHERE status<>'closed'${scope} GROUP BY severity`).all(), status: db.prepare(`SELECT status, COUNT(*) n FROM detection_alerts WHERE 1=1${scope} GROUP BY status`).all() } });
});
const getAlert = (id) => db.prepare(`SELECT ${ALERT} FROM detection_alerts d LEFT JOIN admins a ON a.admin_id=d.assignee_admin_id WHERE d.alert_id=?`).get(v.id(id, 'Alert')) || v.fail('Alert not found.', 404);
router.get('/alerts/:id', (req, res) => {
  const alert = getAlert(req.params.id);
  const rule = engine.listRules().find((r) => r.rule_id === alert.rule_id);
  res.json({
    alert: unpack(alert), rule,
    events: db.prepare(`SELECT ${EVENT_LIST.split(',').map((c) => `s.${c}`).join(',')} FROM alert_events ae JOIN security_events s ON s.event_id=ae.event_id WHERE ae.alert_id=? ORDER BY s.event_time DESC LIMIT 100`).all(alert.alert_id),
    notes: db.prepare('SELECT n.*, a.username FROM alert_notes n LEFT JOIN admins a ON a.admin_id=n.admin_id WHERE n.alert_id=? ORDER BY n.note_id').all(alert.alert_id),
    related: db.prepare("SELECT alert_id,alert_uid,title,severity,status,detected_at FROM detection_alerts WHERE alert_id<>? AND data_origin=? AND ((src_ip IS NOT NULL AND src_ip=?) OR (hostname IS NOT NULL AND hostname=?) OR (username IS NOT NULL AND username=?)) ORDER BY detected_at DESC LIMIT 12").all(alert.alert_id, alert.data_origin, alert.src_ip, alert.hostname, alert.username),
    runs: db.prepare('SELECT r.run_id,r.status,r.started_at,p.name FROM playbook_runs r JOIN playbooks p ON p.playbook_id=r.playbook_id WHERE r.alert_id=? ORDER BY r.run_id DESC').all(alert.alert_id),
    disclaimer: 'This is a heuristic detection. It shows behaviour worth investigating and does not confirm an attack.'
  });
});
router.patch('/alerts/:id', write('alert.triage'), (req, res) => {
  const alert = getAlert(req.params.id);
  const body = req.body, changes = [];
  const status = v.oneOf(body.status, 'Status', ['new', 'acknowledged', 'investigating', 'closed'], alert.status);
  const tier = v.oneOf(body.tier, 'Tier', ['L1', 'L2', 'L3'], alert.tier);
  let assignee = alert.assignee_admin_id;
  if (body.assignee_admin_id !== undefined) {
    assignee = body.assignee_admin_id === null ? null : v.id(body.assignee_admin_id, 'Analyst');
    if (assignee && !db.prepare("SELECT 1 FROM admins WHERE admin_id=? AND active=1 AND role<>'viewer'").get(assignee)) v.fail('Choose an active analyst.');
    if (assignee && assignee !== me(req) && !can(req.operatorRole, 'incident.assign')) v.fail('Only L3 analysts and administrators can assign alerts to someone else.', 403);
  }
  let classification = null, note = null;
  if (status === 'closed') {
    classification = v.oneOf(body.classification ?? alert.classification, 'Classification', ['true_positive', 'false_positive', 'benign', 'undetermined']);
    note = v.text(body.closure_note ?? alert.closure_note, 'Closure note', { min: 4, max: 250 });
  }
  if (status !== alert.status) changes.push(`status=${status}`);
  if (classification) changes.push(classification);
  if (tier !== alert.tier) changes.push(`tier=${tier}`);
  if (assignee !== alert.assignee_admin_id) changes.push(`assignee=${assignee || 'none'}`);
  db.transaction(() => {
    if (alert.legacy_alert_id && status !== alert.status) { // keep the v2 alert in step; its trigger updates this row's workflow columns
      const legacy = status === 'closed' ? 'resolved' : status === 'new' ? 'new' : 'reviewing';
      db.prepare("UPDATE alerts SET status=?,resolved_at=CASE WHEN ? THEN datetime('now') END,resolved_by=?,resolution_note=?,updated_at=datetime('now') WHERE alert_id=?").run(legacy, legacy === 'resolved' ? 1 : 0, legacy === 'resolved' ? me(req) : null, note, alert.legacy_alert_id);
    }
    db.prepare(`UPDATE detection_alerts SET status=@status,tier=@tier,assignee_admin_id=@assignee,classification=@classification,closure_note=@note,
      acknowledged_at=CASE WHEN @status='new' THEN NULL ELSE COALESCE(acknowledged_at,datetime('now')) END,closed_at=CASE WHEN @status='closed' THEN COALESCE(closed_at,datetime('now')) END,
      closed_by=CASE WHEN @status='closed' THEN COALESCE(closed_by,@me) END,updated_at=datetime('now') WHERE alert_id=@id`).run({ status, tier, assignee, classification, note, me: me(req), id: alert.alert_id });
  })();
  audit(me(req), 'alert.update', alert.alert_uid, changes.join(', ') || 'no change');
  bus.emit('alert', { kind: 'updated', alert: { alert_id: alert.alert_id, title: alert.title, severity: alert.severity, rule_id: alert.rule_id } });
  res.json({ ok: true, message: status === 'closed' ? 'Alert closed.' : 'Alert updated.' });
});
router.post('/alerts/:id/notes', write('alert.triage'), (req, res) => {
  const alert = getAlert(req.params.id);
  db.prepare('INSERT INTO alert_notes (alert_id,admin_id,body) VALUES (?,?,?)').run(alert.alert_id, me(req), v.text(req.body.body, 'Note', { min: 2, max: 2000 }));
  audit(me(req), 'alert.note', alert.alert_uid, 'Note added');
  res.json({ ok: true, message: 'Note saved.' });
});

/* ---------- Detection rules ---------- */
router.get('/rules', (_req, res) => {
  const stats = new Map(db.prepare("SELECT rule_id, COUNT(*) alerts, SUM(status<>'closed') open, SUM(classification='false_positive') fp, MAX(detected_at) last FROM detection_alerts GROUP BY rule_id").all().map((r) => [r.rule_id, r]));
  res.json({ last_run: db.prepare("SELECT setting_value v FROM system_settings WHERE setting_key='last_engine_run_utc'").get()?.v || null, rules: engine.listRules().map((r) => ({ ...r, techniques: r.techniques.map(attack.nameOf), stats: stats.get(r.rule_id) || { alerts: 0, open: 0, fp: 0, last: null } })) });
});
router.patch('/rules/:id', write('rule.manage'), (req, res) => {
  const rule = engine.listRules().find((r) => r.rule_id === req.params.id) || v.fail('Rule not found.', 404);
  if (rule.legacy) v.fail('The Python analyzer is configured in System Administration.', 409);
  const params = { ...rule.params };
  for (const [name, value] of Object.entries(req.body.params || {})) { const spec = Object.hasOwn(rule.param_specs, name) ? rule.param_specs[name] : v.fail(`Unknown setting "${name}".`); params[name] = v.integer(value, spec.label, spec.min, spec.max); }
  const enabled = req.body.enabled === undefined ? rule.enabled : Boolean(req.body.enabled);
  const severity = v.oneOf(req.body.severity, 'Severity', ['critical', 'high', 'medium', 'low'], rule.severity);
  db.prepare("UPDATE detection_rules SET enabled=?,severity=?,params=?,updated_by=?,updated_at=datetime('now') WHERE rule_id=?").run(enabled ? 1 : 0, severity, JSON.stringify(params), me(req), rule.rule_id);
  audit(me(req), 'rule.update', rule.rule_id, `enabled=${enabled} severity=${severity} ${JSON.stringify(params)}`);
  res.json({ ok: true, message: `${rule.rule_id} saved. New settings apply to the next events.` });
});
router.post('/rules/scan', write('alert.triage'), (req, res) => {
  const days = v.integer(req.body.days, 'Days', 1, 400, 7);
  const fmt = (t) => new Date(t).toISOString().slice(0, 19).replace('T', ' ');
  const result = engine.run({ from: fmt(Date.now() - days * 86400000), to: fmt(Date.now() + 86400000) });
  audit(me(req), 'rule.scan', `${days} days`, `${result.created.length} new alerts`);
  res.json({ ok: true, ...result, message: `Checked ${days} day(s) of events: ${result.created.length} new alert(s), ${result.updated.length} updated.` });
});

/* ---------- MITRE ATT&CK ---------- */
router.get('/mitre', (req, res) => res.json(attack.coverage(v.integer(req.query.days, 'Days', 1, 365, 30))));

/* ---------- Threat hunting ---------- */
router.get('/hunt/fields', (_req, res) => res.json({ fields: query.FIELDS, groupable: query.GROUPABLE }));
router.post('/hunt/search', (req, res) => {
  const text = v.text(req.body.query, 'Query', { max: 1000, optional: true }) || '', hours = v.integer(req.body.hours, 'Hours', 1, 9600, 168);
  const { where, params } = search(req, text, hours, v.oneOf(req.body.origin === 'all' ? '' : req.body.origin, 'Origin', metrics.ORIGINS, ''));
  const started = process.hrtime.bigint();
  const total = db.prepare(`SELECT COUNT(*) n FROM security_events WHERE ${where}`).get(...params).n;
  const events = db.prepare(`SELECT ${EVENT_LIST} FROM security_events WHERE ${where} ORDER BY event_time DESC, event_id DESC LIMIT 200`).all(...params);
  const groupBy = req.body.group_by ? v.oneOf(req.body.group_by, 'Group by', query.GROUPABLE) : null;
  const groups = groupBy ? db.prepare(`SELECT COALESCE(${groupBy},'(none)') value, COUNT(*) events, SUM(outcome IN ('failure','denied')) failures, MIN(event_time) first_seen, MAX(event_time) last_seen FROM security_events WHERE ${where} GROUP BY ${groupBy} ORDER BY events DESC LIMIT 50`).all(...params) : null;
  const duration = Number((process.hrtime.bigint() - started) / 1000000n);
  if (text) db.prepare('INSERT INTO hunt_history (query,hours,results,duration_ms,admin_id) VALUES (?,?,?,?,?)').run(text, hours, total, duration, me(req));
  res.json({ total, shown: events.length, duration_ms: duration, events, groups, group_by: groupBy });
});
router.get('/hunt/pivot', (req, res) => {
  const type = v.oneOf(req.query.type, 'Entity type', ['ip', 'username', 'hostname', 'file_hash', 'domain']), value = v.text(req.query.value, 'Value', { max: 253 }), hours = hoursOf(req, 720);
  const { where, params } = search(req, `${type}:"${value.replace(/["\\]/g, '')}"`, hours);
  const distinct = (field) => db.prepare(`SELECT ${field} value, COUNT(*) events FROM security_events WHERE ${where} AND ${field} IS NOT NULL GROUP BY ${field} ORDER BY events DESC LIMIT 15`).all(...params);
  const ids = `SELECT event_id FROM security_events WHERE ${where}`;
  const alerts = db.prepare(`SELECT DISTINCT d.alert_id,d.alert_uid,d.title,d.severity,d.status,d.first_seen,d.detected_at,d.rule_id FROM detection_alerts d JOIN alert_events ae ON ae.alert_id=d.alert_id WHERE ae.event_id IN (${ids}) ORDER BY d.first_seen DESC LIMIT 50`).all(...params);
  const iocType = { ip: 'ip', file_hash: 'hash', domain: 'domain' }[type];
  res.json({
    type, value, hours, total: db.prepare(`SELECT COUNT(*) n FROM security_events WHERE ${where}`).get(...params).n,
    entities: { src_ip: distinct('src_ip'), dst_ip: distinct('dst_ip'), username: distinct('username'), hostname: distinct('hostname'), category: distinct('category'), country: distinct('country') }, alerts,
    incidents: alerts.length ? db.prepare(`SELECT DISTINCT i.incident_id,i.title,i.stage,i.severity FROM incidents i JOIN incident_alerts x ON x.incident_id=i.incident_id WHERE x.alert_id IN (SELECT value FROM json_each(?))`).all(JSON.stringify(alerts.map((a) => a.alert_id))) : [],
    ioc: iocType ? db.prepare('SELECT * FROM iocs WHERE type=? AND value=?').get(iocType, value.toLowerCase()) || null : null,
    timeline: db.prepare(`SELECT ${EVENT_LIST} FROM security_events WHERE ${where} ORDER BY event_time DESC, event_id DESC LIMIT 100`).all(...params)
  });
});
/** Statistical leads: things that are rare or out of pattern but that no rule has flagged. */
router.get('/hunt/discover', (req, res) => {
  const hours = hoursOf(req, 168), since = `-${hours} hours`, o = origin(req), and = o ? ` AND data_origin='${o}'` : '';
  const run = (sql, ...a) => db.prepare(sql).all(...a);
  res.json({ hours, leads: [
    { id: 'rare_process', title: 'Rare command lines', why: 'Command lines seen once. Malicious tooling is usually rare.', field: 'command_line', rows: run(`SELECT command_line value, COUNT(*) events, MAX(hostname) context FROM security_events WHERE command_line IS NOT NULL AND event_time>=datetime('now',?)${and} GROUP BY command_line HAVING events=1 LIMIT 10`, since) },
    { id: 'new_pair', title: 'First-time user and source pairs', why: 'Accounts that signed in from an address not seen before this period.', field: 'src_ip', rows: run(`SELECT src_ip value, COUNT(*) events, username context FROM security_events s WHERE category='authentication' AND outcome='success' AND src_ip IS NOT NULL AND event_time>=datetime('now','-1 day')${and} AND NOT EXISTS(SELECT 1 FROM security_events p WHERE p.username=s.username AND p.src_ip=s.src_ip AND p.outcome='success' AND p.event_time<datetime('now','-1 day')) GROUP BY src_ip, username LIMIT 10`) },
    { id: 'many_countries', title: 'Accounts used from several countries', why: 'More than one country for one account.', field: 'username', rows: run(`SELECT username value, COUNT(*) events, group_concat(DISTINCT country) context FROM security_events WHERE category='authentication' AND outcome='success' AND country IS NOT NULL AND username IS NOT NULL AND event_time>=datetime('now',?)${and} GROUP BY username HAVING COUNT(DISTINCT country)>1 LIMIT 10`, since) },
    { id: 'top_talkers', title: 'Largest outbound transfers', why: 'Internal addresses by bytes sent.', field: 'src_ip', rows: run(`SELECT src_ip value, COUNT(*) events, ROUND(SUM(bytes_out)/1048576.0,1)||' MB to '||COUNT(DISTINCT dst_ip)||' destination(s)' context FROM security_events WHERE category='network' AND bytes_out>0 AND src_ip IS NOT NULL AND event_time>=datetime('now',?)${and} GROUP BY src_ip ORDER BY SUM(bytes_out) DESC LIMIT 10`, since) },
    { id: 'unalerted_failures', title: 'Failures with no alert', why: 'Sources with failed or denied activity that stayed under every rule threshold.', field: 'src_ip', rows: run(`SELECT src_ip value, COUNT(*) events, COUNT(DISTINCT username)||' account(s)' context FROM security_events s WHERE outcome IN ('failure','denied') AND src_ip IS NOT NULL AND event_time>=datetime('now',?)${and} AND NOT EXISTS(SELECT 1 FROM detection_alerts d WHERE d.src_ip=s.src_ip) GROUP BY src_ip ORDER BY events DESC LIMIT 10`, since) }
  ] });
});
router.get('/hunt/saved', (req, res) => res.json({ queries: db.prepare('SELECT q.*, a.username FROM saved_queries q LEFT JOIN admins a ON a.admin_id=q.admin_id WHERE q.shared=1 OR q.admin_id=? ORDER BY q.name').all(me(req)), history: db.prepare('SELECT * FROM hunt_history WHERE admin_id=? ORDER BY hunt_id DESC LIMIT 25').all(me(req)) }));
router.post('/hunt/saved', write('hunt.save'), (req, res) => {
  const text = v.text(req.body.query, 'Query', { max: 1000 });
  query.compile(text);
  const row = db.prepare('INSERT INTO saved_queries (name,query,description,hours,shared,admin_id) VALUES (?,?,?,?,?,?)').run(v.text(req.body.name, 'Name', { min: 3, max: 80 }), text, v.text(req.body.description, 'Description', { max: 300, optional: true }), v.integer(req.body.hours, 'Hours', 1, 9600, 168), req.body.shared === false ? 0 : 1, me(req));
  audit(me(req), 'hunt.save', String(row.lastInsertRowid), text);
  res.json({ ok: true, query_id: Number(row.lastInsertRowid), message: 'Query saved.' });
});
router.delete('/hunt/saved/:id', write('hunt.save'), (req, res) => {
  const removed = db.prepare('DELETE FROM saved_queries WHERE query_id=? AND (admin_id=? OR ?)').run(v.id(req.params.id, 'Query'), me(req), can(req.operatorRole, 'rule.manage') ? 1 : 0).changes;
  if (!removed) v.fail('Query not found, or it belongs to someone else.', 404);
  res.json({ ok: true, message: 'Query deleted.' });
});

/* ---------- Threat intelligence ---------- */
router.get('/intel', (req, res) => {
  const q = v.text(req.query.q, 'Search', { max: 200, optional: true });
  const where = q ? "WHERE value LIKE ? ESCAPE '\\' OR threat_type LIKE ? ESCAPE '\\' OR source LIKE ? ESCAPE '\\'" : '', term = q && `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`, args = q ? [term, term, term] : [];
  const seen = db.prepare("SELECT COUNT(*) n FROM security_events WHERE CASE ? WHEN 'ip' THEN src_ip=? OR dst_ip=? WHEN 'domain' THEN domain=? WHEN 'hash' THEN file_hash=? ELSE url=? END");
  res.json({
    providers: intel.providerStatus(), feeds: intel.listFeeds(), geoip: geo.status(), total: db.prepare(`SELECT COUNT(*) n FROM iocs ${where}`).get(...args).n,
    iocs: db.prepare(`SELECT *, (expires_at IS NOT NULL AND expires_at<=datetime('now')) expired FROM iocs ${where} ORDER BY data_origin, updated_at DESC, ioc_id DESC LIMIT 100`).all(...args).map((i) => ({ ...i, sightings: seen.get(i.type, i.value, i.value, i.value, i.value, i.value).n })),
    history: db.prepare("SELECT l.*, a.username FROM intel_lookups l LEFT JOIN admins a ON a.admin_id=l.admin_id ORDER BY l.lookup_id DESC LIMIT 50").all().map((l) => ({ ...l, detail: v.json(l.detail, {}) }))
  });
});
router.post('/intel/lookup', write('intel.lookup'), rateLimit({ max: 30, message: 'Lookup limit reached. Wait a minute.' }), async (req, res) => {
  const value = v.text(req.body.value, 'Indicator', { max: 2000 });
  const type = req.body.type ? v.oneOf(req.body.type, 'Type', ['ip', 'domain', 'hash', 'url']) : intel.detectType(value) || v.fail('Enter an IP address, domain, URL or file hash.');
  const result = await intel.lookup({ type, value, adminId: me(req), refresh: Boolean(req.body.refresh) });
  audit(me(req), 'intel.lookup', result.value, result.overall);
  res.json(result);
});
router.post('/intel/iocs', write('ioc.manage'), (req, res) => {
  const meta = { threat_type: v.text(req.body.threat_type, 'Threat type', { max: 60, optional: true }) || 'unspecified', severity: v.oneOf(req.body.severity, 'Severity', ['critical', 'high', 'medium', 'low'], 'high'), confidence: v.integer(req.body.confidence, 'Confidence', 0, 100, 70), source: v.text(req.body.source, 'Source', { max: 80, optional: true }) || 'manual', description: v.text(req.body.description, 'Description', { max: 500, optional: true }), created_by: me(req) };
  if (req.body.expires_days) meta.expires_at = new Date(Date.now() + v.integer(req.body.expires_days, 'Expiry', 1, 3650) * 86400000).toISOString().slice(0, 19).replace('T', ' ');
  const values = v.text(req.body.values, 'Indicators', { max: 14000 }).split(/[\s,;]+/).filter(Boolean);
  const result = intel.addIocs(values.map((value) => ({ value })), meta);
  if (!result.added) v.fail('None of those values is a valid IP, domain, URL or hash.');
  audit(me(req), 'ioc.add', meta.source, `${result.added} added, ${result.invalid} invalid`);
  // New indicators are matched against stored history as well as future events.
  const fmt = (t) => new Date(t).toISOString().slice(0, 19).replace('T', ' ');
  const matches = ['BW-014', 'BW-008'].flatMap((ruleId) => engine.run({ from: fmt(Date.now() - 30 * 86400000), to: fmt(Date.now() + 86400000), ruleId }).created).length;
  res.json({ ok: true, ...result, matches, message: `${result.added} indicator(s) saved${result.invalid ? `, ${result.invalid} skipped as invalid` : ''}. ${matches} new alert(s) from the last 30 days.` });
});
router.patch('/intel/iocs/:id', write('ioc.manage'), (req, res) => {
  const row = db.prepare('SELECT * FROM iocs WHERE ioc_id=?').get(v.id(req.params.id, 'Indicator')) || v.fail('Indicator not found.', 404);
  db.prepare("UPDATE iocs SET active=?,updated_at=datetime('now') WHERE ioc_id=?").run(req.body.active ? 1 : 0, row.ioc_id);
  audit(me(req), 'ioc.update', row.value, req.body.active ? 'activated' : 'deactivated');
  res.json({ ok: true, message: req.body.active ? 'Indicator activated.' : 'Indicator deactivated.' });
});
router.post('/intel/feeds/:id/sync', write('feed.sync'), async (req, res) => {
  const result = await intel.syncFeed(req.params.id, me(req));
  audit(me(req), 'feed.sync', req.params.id, `${result.added} indicators`);
  res.json({ ok: true, ...result, message: `${result.added} indicator(s) synced.` });
});

/* ---------- Endpoints ---------- */
router.get('/endpoints', (req, res) => res.json({ online_minutes: endpoints.ONLINE_MINUTES, endpoints: endpoints.list(origin(req)) }));
router.get('/endpoints/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM endpoints WHERE endpoint_id=?').get(v.id(req.params.id, 'Endpoint')) || v.fail('Endpoint not found.', 404);
  res.json({ endpoint: { ...row, metrics: v.json(row.metrics, null), status: endpoints.status(row), risk: endpoints.risk(row.hostname, row.data_origin) },
    alerts: db.prepare('SELECT alert_id,alert_uid,title,severity,risk_score,status,first_seen,detected_at FROM detection_alerts WHERE hostname=? AND data_origin=? ORDER BY first_seen DESC LIMIT 50').all(row.hostname, row.data_origin),
    events: db.prepare(`SELECT ${EVENT_LIST} FROM security_events WHERE hostname=? AND data_origin=? ORDER BY event_time DESC LIMIT 50`).all(row.hostname, row.data_origin) });
});
router.patch('/endpoints/:id', write('endpoint.manage'), (req, res) => {
  const criticality = v.oneOf(req.body.criticality, 'Criticality', ['critical', 'high', 'medium', 'low']);
  if (!db.prepare('UPDATE endpoints SET criticality=? WHERE endpoint_id=?').run(criticality, v.id(req.params.id, 'Endpoint')).changes) v.fail('Endpoint not found.', 404);
  audit(me(req), 'endpoint.update', req.params.id, `criticality=${criticality}`);
  res.json({ ok: true, message: 'Asset criticality saved. It affects the risk score of new alerts.' });
});

/* ---------- Response automation ---------- */
const runs = (where, ...args) => db.prepare(`SELECT r.*, p.name, d.title alert_title, d.alert_uid, d.severity, a.username started_by_name FROM playbook_runs r JOIN playbooks p ON p.playbook_id=r.playbook_id LEFT JOIN detection_alerts d ON d.alert_id=r.alert_id LEFT JOIN admins a ON a.admin_id=r.started_by ${where}`).all(...args)
  .map((r) => ({ ...r, steps: db.prepare('SELECT s.*, a.username decided_by_name FROM playbook_run_steps s LEFT JOIN admins a ON a.admin_id=s.decided_by WHERE s.run_id=? ORDER BY s.position').all(r.run_id).map((s) => ({ ...s, label: playbooks.ACTIONS[s.action].label })) }));
router.get('/playbooks', (_req, res) => res.json({ playbooks: playbooks.list(), actions: playbooks.ACTIONS, waiting: runs("WHERE r.status='awaiting_approval' ORDER BY r.run_id DESC LIMIT 50"), runs: runs("WHERE r.status<>'awaiting_approval' ORDER BY r.run_id DESC LIMIT 40") }));
router.patch('/playbooks/:id', write('playbook.manage'), (req, res) => {
  const p = playbooks.get(req.params.id);
  const enabled = req.body.enabled === undefined ? p.enabled : Boolean(req.body.enabled), severity = v.oneOf(req.body.min_severity, 'Minimum severity', ['critical', 'high', 'medium', 'low'], p.min_severity);
  db.prepare("UPDATE playbooks SET enabled=?,min_severity=?,updated_by=?,updated_at=datetime('now') WHERE playbook_id=?").run(enabled ? 1 : 0, severity, me(req), p.playbook_id);
  audit(me(req), 'playbook.update', p.playbook_id, `enabled=${enabled} min_severity=${severity}`);
  res.json({ ok: true, message: 'Playbook saved.' });
});
router.post('/playbooks/:id/run', write('playbook.run'), async (req, res) => {
  const p = playbooks.get(req.params.id);
  if (p.trigger_type === 'incident') v.fail('This playbook starts from an incident.', 409);
  const alert = getAlert(req.body.alert_id);
  const runId = await playbooks.start(p, { alertId: alert.alert_id, adminId: me(req) });
  audit(me(req), 'playbook.run', p.playbook_id, alert.alert_uid);
  const run = runs('WHERE r.run_id=?', runId)[0];
  res.json({ ok: true, run, message: run.status === 'awaiting_approval' ? 'Playbook started. One step is waiting for approval.' : 'Playbook finished.' });
});
router.post('/playbooks/steps/:id/decision', write('playbook.approve'), async (req, res) => {
  if (typeof req.body.approve !== 'boolean') v.fail('Choose approve or reject.');
  const result = await playbooks.decide(v.id(req.params.id, 'Step'), req.body.approve, me(req));
  audit(me(req), req.body.approve ? 'playbook.approve' : 'playbook.reject', result.action, `run ${result.run_id}`);
  res.json({ ok: true, message: req.body.approve ? 'Approved. See the step result for what was done.' : 'Rejected. Nothing was changed.' });
});

/* ---------- Analyst workspace ---------- */
router.get('/workspace', (req, res) => {
  const id = me(req);
  const list = (where, ...args) => db.prepare(`SELECT d.alert_id,d.alert_uid,d.rule_id,d.title,d.severity,d.risk_score,d.status,d.tier,d.src_ip,d.target_asset,d.detected_at,d.data_origin,a.username assignee FROM detection_alerts d LEFT JOIN admins a ON a.admin_id=d.assignee_admin_id WHERE d.status<>'closed' AND ${where} ORDER BY d.risk_score DESC, d.detected_at LIMIT 50`).all(...args);
  const inc = (where, ...args) => db.prepare(`SELECT i.incident_id,i.title,i.severity,i.priority,i.stage,i.updated_at,i.data_origin,a.username assignee FROM incidents i LEFT JOIN admins a ON a.admin_id=i.assignee_admin_id WHERE i.stage NOT IN ('resolved','closed') AND ${where} ORDER BY i.priority, i.updated_at LIMIT 50`).all(...args);
  res.json({
    role: req.operatorRole, mine: { alerts: list('d.assignee_admin_id=?', id), incidents: inc('i.assignee_admin_id=?', id) },
    l1: { queue: list("d.tier='L1' AND d.assignee_admin_id IS NULL"), closed_today: db.prepare("SELECT COUNT(*) n FROM detection_alerts WHERE closed_by=? AND closed_at>=date('now')").get(id).n, false_positives_7d: db.prepare("SELECT COUNT(*) n FROM detection_alerts WHERE classification='false_positive' AND closed_at>=datetime('now','-7 days')").get().n },
    l2: { queue: list("d.tier='L2'"), incidents: inc("i.stage IN ('triage','investigation','containment')") },
    l3: { queue: list("d.tier='L3'"), unassigned: inc('i.assignee_admin_id IS NULL'), approvals: db.prepare("SELECT COUNT(*) n FROM playbook_runs WHERE status='awaiting_approval'").get().n,
      noisy_rules: metrics.report({ days: 30 }).rules.slice(0, 8) }
  });
});

/* ---------- Reports ---------- */
const REPORTS = { daily: ['Daily security report', 1], weekly: ['Weekly threat report', 7], incidents: ['Incident summary', 30], critical: ['Critical alert report', 7], detection: ['Detection performance', 30], workload: ['Analyst workload', 30] };
const minutes = (n) => (n === null ? 'not enough data' : n < 120 ? `${n} min` : `${Math.round(n / 6) / 10} h`);
function tables(type, r) {
  const m = r.metrics;
  const overview = ['Overview', ['metric', 'value'], [['Events', r.events.total], ['Collected events', r.events.collected], ['Simulated events', r.events.simulated], ['Failed sign-ins', r.events.failed_auth], ['Alerts', r.alerts.total], ['Critical alerts', r.alerts.critical], ['High alerts', r.alerts.high], ['Incidents opened', r.incidents.length], ['Mean time to detect', minutes(m.mttd_minutes)], ['Mean time to acknowledge', minutes(m.mtta_minutes)], ['Mean time to respond', minutes(m.mttr_minutes)], ['False-positive rate', m.false_positive_rate === null ? 'no classified alerts' : `${m.false_positive_rate}% of ${m.false_positive_sample}`]]];
  const inc = ['Incidents', ['id', 'priority', 'severity', 'stage', 'title', 'assignee', 'alerts', 'opened_utc', 'resolved_utc', 'origin'], r.incidents.map((i) => [i.incident_id, i.priority, i.severity, i.stage, i.title, i.assignee || 'unassigned', i.alerts, i.created_at, i.resolved_at || '', i.data_origin])];
  const crit = ['Critical and high alerts', ['alert_id', 'severity', 'risk', 'status', 'title', 'source_ip', 'target', 'detected_utc', 'origin'], r.critical_alerts.map((a) => [a.alert_uid, a.severity, a.risk_score, a.classification || a.status, a.title, a.src_ip || '', a.target_asset || '', a.detected_at, a.data_origin])];
  const rules = ['Detection rules', ['rule', 'name', 'alerts', 'open', 'true_positive', 'false_positive', 'benign', 'false_positive_rate', 'average_risk'], r.rules.map((x) => [x.rule_id, x.name, x.alerts, x.open, x.true_positive, x.false_positive, x.benign, x.false_positive_rate === null ? 'n/a' : `${x.false_positive_rate}%`, x.average_risk])];
  const work = ['Analyst workload', ['analyst', 'role', 'open_alerts', 'alerts_closed', 'open_incidents', 'incidents_resolved'], r.workload.map((w) => [w.username, w.role, w.open_alerts, w.alerts_closed, w.open_incidents, w.incidents_resolved])];
  const sources = ['Top alert sources', ['source_ip', 'alerts', 'highest_risk'], r.top_sources.map((s) => [s.src_ip, s.alerts, s.max_risk])];
  return { daily: [overview, crit, inc], weekly: [overview, rules, sources, crit, inc], incidents: [overview, inc], critical: [crit], detection: [overview, rules], workload: [work] }[type];
}
const csvCell = (value) => { let t = String(value ?? ''); if (/^[ \t\r]*[=+\-@]|^[\t\r]/.test(t)) t = `'${t}`; return `"${t.replaceAll('"', '""')}"`; };
router.get('/reports/:type', (req, res) => {
  const type = Object.hasOwn(REPORTS, req.params.type) ? req.params.type : v.fail('Report not found.', 404);
  const [title, defaultDays] = REPORTS[type];
  const r = metrics.report({ days: v.integer(req.query.days, 'Days', 1, 365, defaultDays), origin: origin(req) });
  const format = v.oneOf(req.query.format, 'Format', ['json', 'csv', 'pdf'], 'json');
  const scope = { collected: 'Collected data only', simulated: 'SIMULATED DEMONSTRATION DATA ONLY', all: 'Collected and simulated data combined' }[r.origin];
  if (format === 'json') return res.json({ type, title, scope, ...r });
  audit(me(req), 'report.export', type, `${format} ${r.days} days ${r.origin}`);
  const sections = tables(type, r), file = `bluewatch-${type}-${r.period.end.slice(0, 10)}-${r.days}d`;
  if (format === 'csv') {
    const lines = [[title], ['Period (UTC)', `${r.period.start} to ${r.period.end}`], ['Data', scope], [], ...sections.flatMap(([name, header, rows]) => [[name], header, ...rows, []])];
    return res.set({ 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="${file}.csv"` }).send(`\uFEFF${lines.map((l) => l.map(csvCell).join(',')).join('\r\n')}`);
  }
  const wrap = (t) => t.match(/.{1,96}(?:\s|$)|.{1,96}/g) || [''];
  const lines = [`BlueWatch - ${title}`, `Period: ${r.period.start} to ${r.period.end} UTC (${r.days} day(s))`, `Data: ${scope}`, `Generated: ${r.generated_at} UTC`, 'Detections are heuristic and need analyst confirmation.', '', ...sections.flatMap(([name, header, rows]) => [name.toUpperCase(), ...(rows.length ? rows.flatMap((row) => (name === 'Overview' ? [`  ${row[0]}: ${row[1]}`] : wrap(row.map((c, i) => `${header[i].replaceAll('_', ' ')}: ${c === '' ? '-' : c}`).join(' | ')).map((l, i) => (i ? `    ${l}` : `  ${l}`)))) : ['  None in this period.']), ''])];
  return res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="${file}.pdf"` }).send(buildPdf(lines));
});

/* ---------- Administration ---------- */
router.get('/admin/keys', need('key.manage'), (_req, res) => res.json({ keys: db.prepare('SELECT k.key_id,k.name,k.key_prefix,k.active,k.created_at,k.last_used_at,a.username FROM ingest_keys k LEFT JOIN admins a ON a.admin_id=k.created_by ORDER BY k.key_id DESC').all() }));
router.post('/admin/keys', write('key.manage'), (req, res) => {
  const name = v.text(req.body.name, 'Key name', { min: 3, max: 64 });
  const created = createKey(name, me(req));
  audit(me(req), 'key.create', name, `key ${created.key_id}`);
  res.json({ ok: true, ...created, message: 'Key created. Copy it now: it is not shown again.' });
});
router.delete('/admin/keys/:id', write('key.manage'), (req, res) => {
  if (!db.prepare('UPDATE ingest_keys SET active=0 WHERE key_id=? AND active=1').run(v.id(req.params.id, 'Key')).changes) v.fail('Key not found or already revoked.', 404);
  audit(me(req), 'key.revoke', req.params.id, 'Ingestion key revoked');
  res.json({ ok: true, message: 'Key revoked.' });
});
router.get('/admin/audit', need('audit.read'), (req, res) => {
  const limit = 50, page = v.integer(req.query.page, 'Page', 1, 100000, 1), q = v.text(req.query.q, 'Search', { max: 100, optional: true });
  const term = q && `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`, where = q ? "WHERE l.action LIKE ? ESCAPE '\\' OR l.target LIKE ? ESCAPE '\\' OR a.username LIKE ? ESCAPE '\\'" : '', args = q ? [term, term, term] : [];
  const total = db.prepare(`SELECT COUNT(*) n FROM audit_log l LEFT JOIN admins a ON a.admin_id=l.admin_id ${where}`).get(...args).n;
  res.json({ total, page, pages: Math.max(1, Math.ceil(total / limit)), entries: db.prepare(`SELECT l.*, a.username FROM audit_log l LEFT JOIN admins a ON a.admin_id=l.admin_id ${where} ORDER BY l.audit_id DESC LIMIT ? OFFSET ?`).all(...args, limit, (page - 1) * limit) });
});
router.get('/admin/status', (_req, res) => res.json({ demo: { loaded: demo.loaded(), stream: demo.streamStatus() }, providers: intel.providerStatus(), geoip: geo.status(), live_clients: streams, retention_days: Number(db.prepare("SELECT setting_value v FROM system_settings WHERE setting_key='retention_days'").get()?.v || 0),
  counts: Object.fromEntries(['security_events', 'detection_alerts', 'incidents', 'iocs', 'endpoints', 'playbook_runs', 'audit_log'].map((t) => [t, db.prepare(`SELECT COUNT(*) n FROM ${t}`).get().n])), origins: db.prepare('SELECT data_origin, COUNT(*) n FROM security_events GROUP BY data_origin').all() }));
router.post('/admin/demo', write('demo.manage'), (req, res) => {
  const action = v.oneOf(req.body.action, 'Action', ['load', 'clear', 'start_stream', 'stop_stream']);
  let message;
  if (action === 'load') { const r = demo.load(me(req)); message = `Loaded ${r.accepted} simulated events and raised ${r.alerts_created} alerts.`; }
  if (action === 'clear') { const r = demo.clear(); message = `Removed ${r.events} simulated events, ${r.alerts} alerts and ${r.incidents} incidents. Collected data was not touched.`; }
  if (action === 'start_stream') { demo.startStream(v.integer(req.body.minutes, 'Minutes', 1, 60, 10)); message = 'Live simulation started. Every event it creates is marked simulated.'; }
  if (action === 'stop_stream') { demo.stopStream(); message = 'Live simulation stopped.'; }
  audit(me(req), `demo.${action}`, 'demo', message);
  res.json({ ok: true, message });
});
router.post('/admin/retention', write('settings.manage'), (req, res) => {
  const days = v.integer(req.body.days, 'Retention', 0, 3650);
  db.prepare("UPDATE system_settings SET setting_value=?,updated_by=?,updated_at=datetime('now') WHERE setting_key='retention_days'").run(String(days), me(req));
  audit(me(req), 'settings.retention', 'security_events', `${days} days`);
  res.json({ ok: true, message: days ? `Events older than ${days} days are removed once a day. Events linked to an alert are kept.` : 'Events are kept until you delete them.' });
});
/** Daily retention job. Off unless an administrator sets a number of days. */
function applyRetention() {
  const days = Number(db.prepare("SELECT setting_value v FROM system_settings WHERE setting_key='retention_days'").get()?.v || 0);
  if (!days) return 0;
  const removed = db.prepare("DELETE FROM security_events WHERE event_time<datetime('now',?) AND legacy_event_id IS NULL AND NOT EXISTS(SELECT 1 FROM alert_events ae WHERE ae.event_id=security_events.event_id)").run(`-${days} days`).changes;
  if (removed) audit(null, 'retention.run', 'security_events', `${removed} events older than ${days} days removed`);
  return removed;
}
router.get('/analysts', (_req, res) => res.json({ analysts: db.prepare("SELECT admin_id,username,display_name,role FROM admins WHERE active=1 AND role<>'viewer' ORDER BY username").all() }));

module.exports = router;
module.exports.applyRetention = applyRetention;
