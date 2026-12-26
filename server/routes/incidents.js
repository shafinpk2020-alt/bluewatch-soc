'use strict';

const express = require('express');
const net = require('node:net');
const db = require('../db');
const { requireAdmin, checkCsrf, requirePermission } = require('../middleware/auth');
const { INCIDENT_STATUSES, SEVERITIES, displayBand } = require('../utils/classify');
const { safeText, validNote } = require('../utils/text');
const { audit } = require('../utils/audit');
const { can } = require('../soc/permissions');
const service = require('../soc/incidents');
const v = require('../utils/validate');

const router = express.Router();
router.use(requireAdmin);
const CREATE = requirePermission('incident.create'), NOTE = requirePermission('incident.note');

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
  const stage = service.STAGES.includes(req.query.stage) ? req.query.stage : '';
  const search = safeText(req.query.q, 100);
  const filters = [];
  const params = [];
  if (status) { filters.push('i.status=?'); params.push(status); }
  if (stage) { filters.push('i.stage=?'); params.push(stage); }
  if (req.query.mine === '1') { filters.push('i.assignee_admin_id=?'); params.push(req.session.adminId); }
  if (['collected', 'simulated'].includes(req.query.origin)) { filters.push('i.data_origin=?'); params.push(req.query.origin); }
  if (severity) { filters.push('i.severity=?'); params.push(severity); }
  if (search) {
    filters.push("(i.title LIKE ? ESCAPE '\\' OR COALESCE(i.description,'') LIKE ? ESCAPE '\\' OR COALESCE(i.source_ip,'') LIKE ? ESCAPE '\\')");
    params.push(likeTerm(search), likeTerm(search), likeTerm(search));
  }
  const scope = ['collected', 'simulated'].includes(req.query.origin) ? req.query.origin : '';
  const where = filters.length ? `WHERE ${filters.join(' AND ')}` : '';
  const incidents = db.prepare(`SELECT i.incident_id, i.title, i.description, i.severity, i.status, i.source_ip, i.related_alert_id,
      i.assignee_admin_id, i.created_at, i.updated_at, i.resolved_at, i.resolution_note, i.stage, i.priority, i.escalated, i.data_origin,
      (SELECT COUNT(*) FROM incident_alerts x WHERE x.incident_id=i.incident_id) alert_count,
      a.username AS assignee_username, a.display_name AS assignee_display_name
    FROM incidents i LEFT JOIN admins a ON a.admin_id=i.assignee_admin_id
    ${where} ORDER BY CASE i.status WHEN 'new' THEN 0 WHEN 'investigating' THEN 1 WHEN 'escalated' THEN 2 WHEN 'resolved' THEN 3 ELSE 4 END,
      i.updated_at DESC, i.incident_id DESC LIMIT 200`).all(...params);
  res.json({ incidents, stages: service.STAGES, stage_counts: Object.fromEntries(db.prepare("SELECT stage, COUNT(*) n FROM incidents WHERE ?='' OR data_origin=? GROUP BY stage").all(scope, scope).map((r) => [r.stage, r.n])), operators: operators(), data_origin: 'local_sqlite' });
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
  const alerts = db.prepare(`SELECT d.alert_id,d.alert_uid,d.rule_id,d.title,d.severity,d.risk_score,d.status,d.src_ip,d.target_asset,d.username,d.hostname,d.detected_at,d.first_seen,d.last_seen,d.data_origin,x.added_at
    FROM incident_alerts x JOIN detection_alerts d ON d.alert_id=x.alert_id WHERE x.incident_id=? ORDER BY d.first_seen`).all(id);
  const evidence = db.prepare('SELECT e.*, a.username FROM incident_evidence e LEFT JOIN admins a ON a.admin_id=e.added_by WHERE e.incident_id=? ORDER BY e.evidence_id').all(id).map((e) => ({ ...e, snapshot: v.json(e.snapshot, null) }));
  const history = db.prepare("SELECT l.created_at,l.action,l.detail,a.username FROM audit_log l LEFT JOIN admins a ON a.admin_id=l.admin_id WHERE l.target=? AND l.action LIKE 'incident.%' ORDER BY l.audit_id").all(String(id));
  const runs = db.prepare('SELECT r.run_id,r.status,r.started_at,p.name FROM playbook_runs r JOIN playbooks p ON p.playbook_id=r.playbook_id WHERE r.incident_id=? ORDER BY r.run_id').all(id);
  res.json({ alerts, evidence, history, runs, next_stages: service.TRANSITIONS[incident.stage], incident: present(incident), notes, links, operators: operators(), data_origin: 'local_sqlite' });
});

router.post('/', checkCsrf, CREATE, (req, res) => {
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
  const linkIds = [...new Set((Array.isArray(req.body.detection_alert_ids) ? req.body.detection_alert_ids : []).slice(0, 50).map((a) => v.id(a, 'Alert')))];
  if (alert) { const mirror = db.prepare('SELECT alert_id FROM detection_alerts WHERE legacy_alert_id=?').get(alert.alert_id); if (mirror && !linkIds.includes(mirror.alert_id)) linkIds.unshift(mirror.alert_id); }
  const incidentId = service.create({ title, description: description || null, severity, priority: v.oneOf(req.body.priority, 'Priority', service.PRIORITIES, service.priorityFor(severity)), assigneeId: req.body.assignee_admin_id ? assignee : null, sourceIp: sourceIp || null, adminId: req.session.adminId, alertIds: linkIds });
  if (alert) db.prepare('INSERT INTO incident_links (incident_id, alert_id) VALUES (?,?)').run(incidentId, alert.alert_id);
  if (event) db.prepare('INSERT INTO incident_links (incident_id, event_id) VALUES (?,?)').run(incidentId, event.event_id);
  audit(req.session.adminId, 'incident.create', String(incidentId), title);
  res.json({ ok: true, incident_id: incidentId, message: 'Incident opened.' });
});

router.patch('/:id', checkCsrf, NOTE, (req, res) => {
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
    next.stage = service.stageFromLegacy(req.body.status, current.stage);
    next.escalated = req.body.status === 'escalated' ? 1 : ['new', 'investigating'].includes(req.body.status) ? 0 : current.escalated;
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
  const viaStage = req.body.stage !== undefined;
  if (viaStage) next.stage = v.oneOf(req.body.stage, 'Stage', service.STAGES);
  if (req.body.priority !== undefined) next.priority = v.oneOf(req.body.priority, 'Priority', service.PRIORITIES);
  if (req.body.escalated !== undefined) next.escalated = req.body.escalated ? 1 : 0;
  if (req.body.root_cause !== undefined) next.root_cause = v.text(req.body.root_cause, 'Root cause', { max: 2000, optional: true });
  // L1 may triage and take ownership. Everything after that needs L2; assigning someone else needs L3.
  const changed = Object.keys(next).filter((k) => next[k] !== current[k] && k !== 'status');
  const basic = changed.every((k) => (k === 'stage' && ['triage', 'investigation'].includes(next.stage)) || (k === 'assignee_admin_id' && next.assignee_admin_id === Number(req.session.adminId)));
  if (!basic && !can(req.operatorRole, 'incident.manage')) return res.status(403).json({ error: 'L1 analysts can triage incidents and take ownership. Ask an L2 analyst for this change.' });
  if (changed.includes('assignee_admin_id') && next.assignee_admin_id !== Number(req.session.adminId) && next.assignee_admin_id !== null && !can(req.operatorRole, 'incident.assign') && req.operatorRole !== 'analyst') return res.status(403).json({ error: 'Only L3 analysts and administrators can assign incidents to someone else.' });
  if (next.resolution_note && !validNote(next.resolution_note, 4, 2000)) return res.status(422).json({ error: 'Resolution note must contain 4-2000 characters.' });
  service.update(id, next, req.session.adminId, { enforce: viaStage });
  audit(req.session.adminId, 'incident.update', String(id), changed.length ? changed.map((k) => `${k}=${String(next[k] ?? 'none').slice(0, 60)}`).join(', ') : 'no change');
  res.json({ ok: true, message: 'Incident updated.' });
});

router.post('/:id/notes', checkCsrf, NOTE, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || !db.prepare('SELECT incident_id FROM incidents WHERE incident_id=?').get(id)) return res.status(404).json({ error: 'Incident not found.' });
  const body = safeText(req.body.body, 2000);
  if (!validNote(body, 4, 2000)) return res.status(422).json({ error: 'Note must contain 4-2000 characters.' });
  db.prepare("INSERT INTO incident_notes (incident_id, admin_id, kind, body) VALUES (?,?,'note',?)").run(id, req.session.adminId, body);
  audit(req.session.adminId, 'incident.note', String(id), 'Note added');
  db.prepare("UPDATE incidents SET updated_at=datetime('now') WHERE incident_id=?").run(id);
  res.json({ ok: true, message: 'Investigation note saved.' });
});

router.post('/:id/links', checkCsrf, requirePermission('incident.manage'), (req, res) => {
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

router.post('/:id/alerts', checkCsrf, requirePermission('incident.manage'), (req, res) => {
  const id = v.id(req.params.id, 'Incident');
  service.get(id);
  const alert = db.prepare('SELECT alert_id,alert_uid,title FROM detection_alerts WHERE alert_id=?').get(v.id(req.body.alert_id, 'Alert')) || v.fail('Alert not found.', 404);
  const added = service.attachAlert(id, alert.alert_id, req.session.adminId);
  if (added) service.addNote(id, req.session.adminId, 'evidence', `Linked alert ${alert.alert_uid}: ${alert.title}`);
  audit(req.session.adminId, 'incident.link', String(id), alert.alert_uid);
  res.json({ ok: true, message: added ? 'Alert linked.' : 'That alert was already linked.' });
});

router.post('/:id/evidence', checkCsrf, requirePermission('incident.manage'), (req, res) => {
  const id = v.id(req.params.id, 'Incident');
  service.get(id);
  const kind = v.oneOf(req.body.kind, 'Evidence type', ['event', 'ioc', 'file', 'log', 'other']);
  let reference = v.text(req.body.reference, 'Reference', { max: 500 });
  const description = v.text(req.body.description, 'Description', { min: 4, max: 1000 });
  const sha256 = v.text(req.body.sha256, 'SHA-256', { optional: true, max: 64, pattern: /^[A-Fa-f0-9]{64}$/ });
  let snapshot = null;
  if (kind === 'event') {
    // The event is copied into the case so evidence survives log retention.
    const event = db.prepare('SELECT * FROM security_events WHERE event_id=? OR event_uid=?').get(Number(reference) || 0, reference) || v.fail('That event was not found.', 404);
    reference = event.event_uid; snapshot = JSON.stringify(event);
  }
  db.prepare('INSERT INTO incident_evidence (incident_id,kind,reference,description,sha256,snapshot,added_by) VALUES (?,?,?,?,?,?,?)').run(id, kind, reference, description, sha256, snapshot, req.session.adminId);
  service.addNote(id, req.session.adminId, 'evidence', `Evidence added (${kind}): ${reference}`);
  audit(req.session.adminId, 'incident.evidence', String(id), `${kind} ${reference}`);
  res.json({ ok: true, message: 'Evidence saved.' });
});

module.exports = router;
