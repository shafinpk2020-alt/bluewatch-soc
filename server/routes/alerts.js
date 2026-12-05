'use strict';

const express = require('express');
const db = require('../db');
const { requireAdmin, checkCsrf, denyViewer } = require('../middleware/auth');
const { displayBand, CRITICAL_FAILURES } = require('../utils/classify');
const { safeText } = require('../utils/text');
const { audit } = require('../utils/audit');
const router = express.Router();
router.use(requireAdmin);

function likeTerm(value) { return `%${value.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`; }

const fields = `alert_id,severity,username,source_ip,first_event_id,last_event_id,first_seen_utc,last_seen_utc,failure_count,status,created_at,resolved_at,resolution_note,
  CASE WHEN severity='high' AND failure_count>=${CRITICAL_FAILURES} THEN 'critical' ELSE severity END AS display_band`;

router.get('/', (req, res) => {
  const status = ['new', 'reviewing', 'resolved'].includes(req.query.status) ? req.query.status : '';
  const band = ['critical', 'high', 'medium', 'low'].includes(req.query.band) ? req.query.band : '';
  const search = safeText(req.query.q, 100);
  const filters = [];
  const params = [];
  if (status) { filters.push('status=?'); params.push(status); }
  if (band === 'critical') filters.push(`severity='high' AND failure_count>=${CRITICAL_FAILURES}`);
  if (band === 'high') filters.push(`severity='high' AND failure_count<${CRITICAL_FAILURES}`);
  if (band === 'medium' || band === 'low') { filters.push('severity=?'); params.push(band); }
  if (search) { filters.push("(username LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\')"); params.push(likeTerm(search), likeTerm(search)); }
  const where = filters.length ? ` WHERE ${filters.join(' AND ')}` : '';
  const order = status || band || search
    ? 'created_at DESC, alert_id DESC'
    : "CASE status WHEN 'new' THEN 0 WHEN 'reviewing' THEN 1 ELSE 2 END, created_at DESC, alert_id DESC";
  const alerts = db.prepare(`SELECT ${fields} FROM alerts${where} ORDER BY ${order} LIMIT 500`).all(...params);
  res.json({ alerts, critical_failures: CRITICAL_FAILURES });
});

router.get('/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(404).json({ error: 'Alert not found.' });
  const alert = db.prepare(`SELECT ${fields} FROM alerts WHERE alert_id=?`).get(id);
  if (!alert) return res.status(404).json({ error: 'Alert not found.' });
  const events = db.prepare(`SELECT event_id, username, source_ip, outcome, event_source source, event_time
    FROM login_events WHERE username=? AND source_ip=? AND outcome='failure' AND event_time BETWEEN ? AND ?
    ORDER BY event_time, event_id`).all(alert.username, alert.source_ip, alert.first_seen_utc, alert.last_seen_utc);
  const incident = db.prepare('SELECT incident_id, title, status FROM incidents WHERE related_alert_id=?').get(id);
  res.json({ data_origin: 'local_sqlite', alert: { ...alert, display_band: alert.display_band || displayBand(alert.severity, alert.failure_count) }, events, incident });
});

router.post('/:id/status', checkCsrf, denyViewer, (req, res) => {
  const id = Number(req.params.id),status = req.body.status;
  if (!Number.isSafeInteger(id) || id < 1 || !['new','reviewing','resolved'].includes(status)) return res.status(422).json({ error:'Invalid alert update.' });
  if (!db.prepare('SELECT alert_id FROM alerts WHERE alert_id=?').get(id)) return res.status(404).json({ error:'Alert not found.' });
  if (status === 'resolved') {
    const note = typeof req.body.resolution_note === 'string' ? req.body.resolution_note.trim() : '';
    if (Array.from(note).length < 4 || Array.from(note).length > 250) return res.status(422).json({ error:'Resolution note must contain 4-250 characters.' });
    db.prepare("UPDATE alerts SET status='resolved',resolved_at=datetime('now'),resolved_by=?,resolution_note=?,updated_at=datetime('now') WHERE alert_id=?").run(req.session.adminId,note,id);
  } else {
    db.prepare("UPDATE alerts SET status=?,resolved_at=NULL,resolved_by=NULL,resolution_note=NULL,updated_at=datetime('now') WHERE alert_id=?").run(status,id);
  }
  audit(req.session.adminId, 'alert.status', String(id), status);
  res.json({ ok:true,message:'Alert status updated.' });
});

module.exports = router;
