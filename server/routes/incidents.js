'use strict';

const express = require('express');
const net = require('node:net');
const db = require('../db');
const { requireAdmin, checkCsrf, denyViewer } = require('../middleware/auth');
const { INCIDENT_STATUSES, SEVERITIES, displayBand } = require('../utils/classify');
const { safeText, validNote } = require('../utils/text');
const { audit } = require('../utils/audit');

const router = express.Router();
router.use(requireAdmin);

function operators() {
  return db.prepare(`SELECT admin_id, username, display_name, role FROM admins WHERE active=1 ORDER BY username`).all();
}

function present(row) {
  return row;
}

function likeTerm(value) { return `%${value.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`; }

router.get('/', (req, res) => {
  const status = INCIDENT_STATUSES.includes(req.query.status) ? req.query.status : '';
  const severity = SEVERITIES.includes(req.query.severity) ? req.query.severity : '';
  const search = safeText(req.query.q, 100);
  const filters = [];
  const params = [];
  if (status) { filters.push('i.status=?'); params.push(status); }
  if (severity) { filters.push('i.severity=?'); params.push(severity); }
  if (search) {
    filters.push("(i.title LIKE ? ESCAPE '\\' OR COALESCE(i.description,'') LIKE ? ESCAPE '\\' OR COALESCE(i.source_ip,'') LIKE ? ESCAPE '\\')");
    params.push(likeTerm(search), likeTerm(search), likeTerm(search));
  }
  const where = filters.length ? `WHERE ${filters.join(' AND ')}` : '';
  const incidents = db.prepare(`SELECT i.incident_id, i.title, i.description, i.severity, i.status, i.source_ip, i.related_alert_id,
      i.assignee_admin_id, i.created_at, i.updated_at, i.resolved_at, i.resolution_note,
      a.username AS assignee_username, a.display_name AS assignee_display_name
    FROM incidents i LEFT JOIN admins a ON a.admin_id=i.assignee_admin_id
    ${where} ORDER BY CASE i.status WHEN 'new' THEN 0 WHEN 'investigating' THEN 1 WHEN 'escalated' THEN 2 WHEN 'resolved' THEN 3 ELSE 4 END,
      i.updated_at DESC, i.incident_id DESC LIMIT 200`).all(...params);
  res.json({ incidents, operators: operators(), data_origin: 'local_sqlite' });
});

router.get('/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(404).json({ error: 'Incident not found.' });
  const incident = db.prepare(`SELECT i.*, a.username AS assignee_username, c.username AS created_by_username
    FROM incidents i
    LEFT JOIN admins a ON a.admin_id=i.assignee_admin_id
    LEFT JOIN admins c ON c.admin_id=i.created_by
    WHERE i.incident_id=?`).get(id);
  if (!incident) return res.status(404).json({ error: 'Incident not found.' });
  const notes = db.prepare(`SELECT n.note_id, n.kind, n.body, n.created_at, a.username
    FROM incident_notes n LEFT JOIN admins a ON a.admin_id=n.admin_id
    WHERE n.incident_id=? ORDER BY n.created_at, n.note_id`).all(id);
  const links = db.prepare(`SELECT l.link_id, l.event_id, l.alert_id, l.created_at, e.event_time, e.username AS event_user, e.outcome, e.event_source
    FROM incident_links l LEFT JOIN login_events e ON e.event_id=l.event_id
    WHERE l.incident_id=? ORDER BY l.created_at`).all(id);
  res.json({ incident: present(incident), notes, links, operators: operators(), data_origin: 'local_sqlite' });
});

router.post('/', checkCsrf, denyViewer, (req, res) => {
  const alertId = Number(req.body.alert_id);
  const eventId = Number(req.body.event_id);
  const hasAlert = Number.isSafeInteger(alertId) && alertId > 0;
  const alert = hasAlert ? db.prepare('SELECT * FROM alerts WHERE alert_id=?').get(alertId) : null;
  if (hasAlert && !alert) return res.status(404).json({ error: 'Alert not found.' });
  if (alert) {
    const existing = db.prepare('SELECT incident_id, title, status FROM incidents WHERE related_alert_id=?').get(alert.alert_id);
    if (existing) return res.json({ ok: true, existing: true, incident: existing, message: 'An incident already exists for this alert.' });
  }
  const title = safeText(req.body.title, 140) || (alert ? safeText(`Repeated failed sign-ins for ${alert.username}`, 140) : '');
  const description = typeof req.body.description === 'string' ? safeText(req.body.description, 2000) : '';
  const sourceIp = safeText(req.body.source_ip, 45) || alert?.source_ip || '';
  const severity = SEVERITIES.includes(req.body.severity) ? req.body.severity : (alert ? displayBand(alert.severity, alert.failure_count) : '');
  const assignee = Number(req.body.assignee_admin_id);
  if (!/^[\p{L}\p{N} .,:'()#@/_-]{4,140}$/u.test(title)) return res.status(422).json({ error: 'Title must be 4-140 characters.' });
  if (description && !validNote(description, 1, 2000)) return res.status(422).json({ error: 'Description contains unsupported characters.' });
  if (sourceIp && !net.isIP(sourceIp)) return res.status(422).json({ error: 'Enter a valid source IP or leave it blank.' });
  if (!SEVERITIES.includes(severity)) return res.status(422).json({ error: 'Choose a severity.' });
  if (req.body.assignee_admin_id && (!Number.isSafeInteger(assignee) || !db.prepare('SELECT admin_id FROM admins WHERE admin_id=? AND active=1').get(assignee))) {
    return res.status(422).json({ error: 'Choose an active analyst.' });
  }
  const event = Number.isSafeInteger(eventId) && eventId > 0 ? db.prepare('SELECT event_id FROM login_events WHERE event_id=?').get(eventId) : null;
  if (req.body.event_id && !event) return res.status(422).json({ error: 'That event was not found.' });
  const save = db.transaction(() => {
    const created = db.prepare(`INSERT INTO incidents (title, description, severity, status, assignee_admin_id, related_alert_id, source_ip, created_by)
      VALUES (?,?,?,'new',?,?,?,?)`).run(title, description || null, severity, req.body.assignee_admin_id ? assignee : null, alert?.alert_id || null, sourceIp || null, req.session.adminId);
    const id = Number(created.lastInsertRowid);
    db.prepare("INSERT INTO incident_notes (incident_id, admin_id, kind, body) VALUES (?,?,'system',?)")
      .run(id, req.session.adminId, 'Incident opened.');
    if (alert) db.prepare('INSERT INTO incident_links (incident_id, alert_id) VALUES (?,?)').run(id, alert.alert_id);
    if (event) db.prepare('INSERT INTO incident_links (incident_id, event_id) VALUES (?,?)').run(id, event.event_id);
    return id;
  });
  const incidentId = save();
  audit(req.session.adminId, 'incident.create', String(incidentId), title);
  res.json({ ok: true, incident_id: incidentId, message: 'Incident opened.' });
});

router.patch('/:id', checkCsrf, denyViewer, (req, res) => {
  const id = Number(req.params.id);
  const current = Number.isSafeInteger(id) ? db.prepare('SELECT * FROM incidents WHERE incident_id=?').get(id) : null;
  if (!current) return res.status(404).json({ error: 'Incident not found.' });
  const next = { ...current };
  if (req.body.title !== undefined) {
    const title = safeText(req.body.title, 140);
    if (!/^[\p{L}\p{N} .,:'()#@/_-]{4,140}$/u.test(title)) return res.status(422).json({ error: 'Title must be 4-140 characters.' });
    next.title = title;
  }
  if (req.body.description !== undefined) {
    const description = safeText(req.body.description, 2000);
    if (description && !validNote(description, 1, 2000)) return res.status(422).json({ error: 'Description contains unsupported characters.' });
    next.description = description || null;
  }
  if (req.body.severity !== undefined) {
    if (!SEVERITIES.includes(req.body.severity)) return res.status(422).json({ error: 'Choose a severity.' });
    next.severity = req.body.severity;
  }
  if (req.body.status !== undefined) {
    if (!INCIDENT_STATUSES.includes(req.body.status)) return res.status(422).json({ error: 'Choose a valid incident status.' });
    next.status = req.body.status;
  }
  if (req.body.source_ip !== undefined) {
    const sourceIp = safeText(req.body.source_ip, 45);
    if (sourceIp && !net.isIP(sourceIp)) return res.status(422).json({ error: 'Enter a valid source IP or leave it blank.' });
    next.source_ip = sourceIp || null;
  }
  if (req.body.assignee_admin_id !== undefined) {
    if (req.body.assignee_admin_id === null || req.body.assignee_admin_id === '') next.assignee_admin_id = null;
    else {
      const assignee = Number(req.body.assignee_admin_id);
      if (!Number.isSafeInteger(assignee) || !db.prepare('SELECT admin_id FROM admins WHERE admin_id=? AND active=1').get(assignee)) return res.status(422).json({ error: 'Choose an active analyst.' });
      next.assignee_admin_id = assignee;
    }
  }
  if (req.body.resolution_note !== undefined) {
    const note = safeText(req.body.resolution_note, 2000);
    if (note && !validNote(note, 4, 2000)) return res.status(422).json({ error: 'Resolution note must contain 4-2000 characters.' });
    next.resolution_note = note || null;
  }
  if (['resolved', 'closed'].includes(next.status) && !validNote(next.resolution_note || '', 4, 2000)) {
    return res.status(422).json({ error: 'Add a resolution note of 4-2000 characters before resolving or closing.' });
  }
  const closing = ['resolved', 'closed'].includes(next.status);
  const save = db.transaction(() => {
    db.prepare(`UPDATE incidents SET title=?, description=?, severity=?, status=?, assignee_admin_id=?, source_ip=?, resolution_note=?,
      resolved_at=CASE WHEN ? THEN datetime('now') ELSE NULL END, resolved_by=CASE WHEN ? THEN ? ELSE NULL END, updated_at=datetime('now')
      WHERE incident_id=?`).run(next.title, next.description, next.severity, next.status, next.assignee_admin_id, next.source_ip, next.resolution_note, closing ? 1 : 0, closing ? 1 : 0, req.session.adminId, id);
    if (next.status !== current.status) {
      db.prepare("INSERT INTO incident_notes (incident_id, admin_id, kind, body) VALUES (?,?,'status',?)")
        .run(id, req.session.adminId, `Status changed from ${current.status} to ${next.status}.`);
    }
    if (next.assignee_admin_id !== current.assignee_admin_id) {
      const name = next.assignee_admin_id ? db.prepare('SELECT username FROM admins WHERE admin_id=?').get(next.assignee_admin_id)?.username : 'nobody';
      db.prepare("INSERT INTO incident_notes (incident_id, admin_id, kind, body) VALUES (?,?,'status',?)")
        .run(id, req.session.adminId, `Assignment changed to ${name}.`);
    }
  });
  save();
  audit(req.session.adminId, 'incident.update', String(id), next.status);
  res.json({ ok: true, message: 'Incident updated.' });
});

router.post('/:id/notes', checkCsrf, denyViewer, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || !db.prepare('SELECT incident_id FROM incidents WHERE incident_id=?').get(id)) return res.status(404).json({ error: 'Incident not found.' });
  const body = safeText(req.body.body, 2000);
  if (!validNote(body, 4, 2000)) return res.status(422).json({ error: 'Note must contain 4-2000 characters.' });
  db.prepare("INSERT INTO incident_notes (incident_id, admin_id, kind, body) VALUES (?,?,'note',?)").run(id, req.session.adminId, body);
  db.prepare("UPDATE incidents SET updated_at=datetime('now') WHERE incident_id=?").run(id);
  res.json({ ok: true, message: 'Investigation note saved.' });
});

router.post('/:id/links', checkCsrf, denyViewer, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || !db.prepare('SELECT incident_id FROM incidents WHERE incident_id=?').get(id)) return res.status(404).json({ error: 'Incident not found.' });
  const eventId = Number(req.body.event_id);
  const alertId = Number(req.body.alert_id);
  const event = Number.isSafeInteger(eventId) && eventId > 0 ? db.prepare('SELECT event_id FROM login_events WHERE event_id=?').get(eventId) : null;
  const alert = Number.isSafeInteger(alertId) && alertId > 0 ? db.prepare('SELECT alert_id FROM alerts WHERE alert_id=?').get(alertId) : null;
  if (!event && !alert) return res.status(422).json({ error: 'Provide an event ID or an alert ID that exists.' });
  const duplicate = db.prepare(`SELECT link_id FROM incident_links WHERE incident_id=? AND event_id IS ? AND alert_id IS ?`)
    .get(id, event?.event_id || null, alert?.alert_id || null);
  if (!duplicate) db.prepare('INSERT INTO incident_links (incident_id, event_id, alert_id) VALUES (?,?,?)').run(id, event?.event_id || null, alert?.alert_id || null);
  db.prepare("INSERT INTO incident_notes (incident_id, admin_id, kind, body) VALUES (?,?,'evidence',?)")
    .run(id, req.session.adminId, `Linked ${event ? `event ${event.event_id}` : ''}${event && alert ? ' and ' : ''}${alert ? `alert ${alert.alert_id}` : ''}.`);
  db.prepare("UPDATE incidents SET updated_at=datetime('now') WHERE incident_id=?").run(id);
  res.json({ ok: true, message: duplicate ? 'That reference was already linked.' : 'Evidence reference saved.' });
});

module.exports = router;
