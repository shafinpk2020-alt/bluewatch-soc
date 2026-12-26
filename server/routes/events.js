'use strict';

const express = require('express');
const net = require('node:net');
const db = require('../db');
const { requireAdmin, checkCsrf, denyViewer } = require('../middleware/auth');
const { displayBand } = require('../utils/classify');
const { audit } = require('../utils/audit');
const { afterLegacyInsert } = require('../soc/pipeline');
const router = express.Router();
router.use(requireAdmin);

function safeText(value, max) { return typeof value === 'string' ? Array.from(value.trim()).slice(0, max).join('') : ''; }
function likeTerm(value) { return `%${value.replace(/[\\%_]/g, (character) => `\\${character}`)}%`; }

const sorts = { time: 'event_time', username: 'username', ip: 'source_ip', outcome: 'outcome' };
const eventFields = `event_id, username, source_ip, outcome, event_source source, event_time,
  (SELECT CASE WHEN a.severity='high' AND a.failure_count>=15 THEN 'critical' ELSE a.severity END
    FROM alerts a WHERE a.username=login_events.username AND a.source_ip=login_events.source_ip
      AND login_events.outcome='failure' AND login_events.event_time BETWEEN a.first_seen_utc AND a.last_seen_utc
    ORDER BY a.alert_id DESC LIMIT 1) AS alert_band`;

function present(row) {
  return { ...row, severity: row.alert_band || (row.outcome === 'failure' ? 'low' : 'info') };
}

router.get('/', (req, res) => {
  const page = Math.max(1, Math.min(10000, Number.parseInt(req.query.page, 10) || 1));
  const rawLimit = Number.parseInt(req.query.limit, 10);
  const limit = [15, 25, 50].includes(rawLimit) ? rawLimit : 15;
  const outcome = ['success', 'failure'].includes(req.query.outcome) ? req.query.outcome : '';
  const source = ['sample_data', 'demo_simulator'].includes(req.query.source) ? req.query.source : '';
  const band = ['critical', 'high', 'medium', 'low', 'info'].includes(req.query.severity) ? req.query.severity : '';
  const search = safeText(req.query.q, 100);
  const sort = sorts[req.query.sort] || 'event_time';
  const direction = req.query.dir === 'asc' ? 'ASC' : 'DESC';
  const filters = [];
  const params = [];
  if (outcome) { filters.push('outcome=?'); params.push(outcome); }
  if (source) { filters.push('event_source=?'); params.push(source); }
  if (search) { filters.push("(username LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\')"); params.push(likeTerm(search), likeTerm(search)); }
  if (band) {
    const bandExpr = `COALESCE((SELECT CASE WHEN a.severity='high' AND a.failure_count>=15 THEN 'critical' ELSE a.severity END
      FROM alerts a WHERE a.username=login_events.username AND a.source_ip=login_events.source_ip
      AND login_events.outcome='failure' AND login_events.event_time BETWEEN a.first_seen_utc AND a.last_seen_utc
      ORDER BY a.alert_id DESC LIMIT 1), CASE WHEN outcome='failure' THEN 'low' ELSE 'info' END)`;
    filters.push(`${bandExpr}=?`);
    params.push(band);
  }
  const where = filters.length ? ` WHERE ${filters.join(' AND ')}` : '';
  const total = db.prepare(`SELECT COUNT(*) total FROM login_events${where}`).get(...params).total;
  const events = db.prepare(`SELECT ${eventFields} FROM login_events${where} ORDER BY ${sort} ${direction}, event_id DESC LIMIT ? OFFSET ?`)
    .all(...params, limit, (page - 1) * limit).map(present);
  res.json({ events, total, page, pages: Math.max(1, Math.ceil(total / limit)), limit });
});

router.get('/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(404).json({ error: 'Event not found.' });
  const event = db.prepare(`SELECT ${eventFields} FROM login_events WHERE event_id=?`).get(id);
  if (!event) return res.status(404).json({ error: 'Event not found.' });
  const relatedAlerts = db.prepare(`SELECT alert_id, severity, failure_count, status, first_seen_utc, last_seen_utc
    FROM alerts WHERE username=? AND source_ip=? ORDER BY created_at DESC LIMIT 20`).all(event.username, event.source_ip)
    .map((row) => ({ ...row, display_band: displayBand(row.severity, row.failure_count) }));
  const nearby = db.prepare(`SELECT event_id, username, source_ip, outcome, event_source source, event_time
    FROM login_events WHERE source_ip=? AND event_id<>? ORDER BY event_time DESC LIMIT 8`).all(event.source_ip, id);
  res.json({
    data_origin: 'local_sqlite',
    event: present(event),
    related_alerts: relatedAlerts,
    nearby,
    destination_recorded: false,
    destination_note: 'This record does not include a destination address. It was stored by the local BlueWatch authentication demo.'
  });
});

router.post('/', checkCsrf, denyViewer, (req, res) => {
  const username = safeText(req.body.username, 64);
  const sourceIp = safeText(req.body.source_ip, 45);
  const outcome = req.body.outcome;
  if (Array.from(username).length < 1 || !/^[\p{L}\p{N}_.@-]+$/u.test(username)) return res.status(422).json({ error: 'Use 1-64 letters, numbers, dot, underscore, @, or dash for the demo username.' });
  if (!net.isIP(sourceIp)) return res.status(422).json({ error: 'Enter a valid IPv4 or IPv6 address.' });
  if (!['success', 'failure'].includes(outcome)) return res.status(422).json({ error: 'Choose a successful or failed result.' });
  const result = db.prepare("INSERT INTO login_events (username,source_ip,outcome,event_source,simulated_by_admin_id) VALUES (?,?,?,'demo_simulator',?)")
    .run(username, sourceIp, outcome, req.session.adminId);
  afterLegacyInsert(Number(result.lastInsertRowid));
  audit(req.session.adminId, 'event.simulate', String(result.lastInsertRowid), `${outcome} ${sourceIp}`);
  res.json({ ok: true, message: 'Demo login event recorded. No password was collected.' });
});

module.exports = router;
