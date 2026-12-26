'use strict';

const db = require('../db');
const bus = require('./bus');
const { notify } = require('./notify');
const { fail } = require('../utils/validate');

const STAGES = ['new', 'triage', 'investigation', 'containment', 'remediation', 'resolved', 'closed'];
const TRANSITIONS = {
  new: ['triage'], triage: ['investigation', 'resolved'], investigation: ['containment', 'triage', 'resolved'],
  containment: ['remediation', 'investigation'], remediation: ['resolved', 'containment'], resolved: ['closed', 'investigation'], closed: ['investigation']
};
const PRIORITIES = ['P1', 'P2', 'P3', 'P4'];
const priorityFor = (severity) => ({ critical: 'P1', high: 'P2', medium: 'P3' })[severity] || 'P4';
// v2 clients read "status"; it is always derived from the stage so both views agree.
const legacyStatus = (stage, escalated) => (stage === 'new' || stage === 'resolved' || stage === 'closed' ? stage : escalated ? 'escalated' : 'investigating');
const stageFromLegacy = (status, current) => (status === 'investigating' || status === 'escalated' ? (['triage', 'investigation', 'containment', 'remediation'].includes(current) ? current : 'investigation') : status);

const addNote = (incidentId, adminId, kind, body) => db.prepare('INSERT INTO incident_notes (incident_id,admin_id,kind,body) VALUES (?,?,?,?)').run(incidentId, adminId, kind, String(body).slice(0, 2000));
const get = (id) => db.prepare('SELECT * FROM incidents WHERE incident_id=?').get(id) || fail('Incident not found.', 404);
const publish = (id, kind) => { const i = get(id); bus.emit('incident', { kind, incident: { incident_id: i.incident_id, title: i.title, stage: i.stage, severity: i.severity, priority: i.priority } }); };

function create({ title, description = null, severity, priority, assigneeId = null, sourceIp = null, adminId = null, alertIds = [], origin, opened = 'Incident opened.' }) {
  const id = db.transaction(() => {
    const alerts = alertIds.map((a) => db.prepare('SELECT alert_id,legacy_alert_id,data_origin FROM detection_alerts WHERE alert_id=?').get(a) || fail('Alert not found.', 404));
    const legacy = alerts.find((a) => a.legacy_alert_id && !db.prepare('SELECT 1 FROM incidents WHERE related_alert_id=?').get(a.legacy_alert_id));
    const row = db.prepare(`INSERT INTO incidents (title,description,severity,status,assignee_admin_id,related_alert_id,source_ip,created_by,stage,priority,data_origin) VALUES (?,?,?,'new',?,?,?,?,'new',?,?)`)
      .run(title.slice(0, 140), description, severity, assigneeId, legacy?.legacy_alert_id || null, sourceIp, adminId, priority || priorityFor(severity), origin || (alerts.length && alerts.every((a) => a.data_origin === 'simulated') ? 'simulated' : 'collected'));
    const incidentId = Number(row.lastInsertRowid);
    addNote(incidentId, adminId, 'system', opened);
    for (const a of alerts) attachAlert(incidentId, a.alert_id, adminId);
    return incidentId;
  })();
  publish(id, 'created');
  if (assigneeId && assigneeId !== adminId) notify({ target: assigneeId, severity, title: `Incident #${id} assigned to you`, body: title, link: `#/incidents/${id}` });
  return id;
}
/** Only a person linking an alert counts as acknowledgement; automation must not improve response-time figures. */
function attachAlert(incidentId, alertId, adminId = null) {
  const result = db.prepare('INSERT OR IGNORE INTO incident_alerts (incident_id,alert_id) VALUES (?,?)').run(incidentId, alertId);
  if (adminId) db.prepare("UPDATE detection_alerts SET status=CASE WHEN status IN ('new','acknowledged') THEN 'investigating' ELSE status END, acknowledged_at=COALESCE(acknowledged_at,datetime('now')), updated_at=datetime('now') WHERE alert_id=? AND legacy_alert_id IS NULL").run(alertId);
  return result.changes;
}
function update(id, patch, adminId, { enforce = true } = {}) {
  const now = get(id);
  const next = { ...now, ...patch };
  if (enforce && next.stage !== now.stage && !TRANSITIONS[now.stage].includes(next.stage)) fail(`An incident cannot move from ${now.stage} to ${next.stage}. Next options: ${TRANSITIONS[now.stage].join(', ')}.`);
  const done = ['resolved', 'closed'].includes(next.stage);
  if (done && Array.from((next.resolution_note || '').trim()).length < 4) fail('Add a resolution note of 4-2000 characters before resolving or closing.');
  db.transaction(() => {
    db.prepare(`UPDATE incidents SET title=@title,description=@description,severity=@severity,priority=@priority,stage=@stage,escalated=@escalated,status=@status,assignee_admin_id=@assignee_admin_id,source_ip=@source_ip,
      resolution_note=@resolution_note,root_cause=@root_cause,
      triaged_at=CASE WHEN @stage<>'new' THEN COALESCE(triaged_at,datetime('now')) ELSE triaged_at END,
      contained_at=CASE WHEN @reached THEN COALESCE(contained_at,datetime('now')) ELSE contained_at END,
      resolved_at=CASE WHEN @done THEN COALESCE(resolved_at,datetime('now')) ELSE NULL END, resolved_by=CASE WHEN @done THEN COALESCE(resolved_by,@adminId) ELSE NULL END,
      closed_at=CASE WHEN @stage='closed' THEN COALESCE(closed_at,datetime('now')) ELSE NULL END, updated_at=datetime('now') WHERE incident_id=@incident_id`)
      .run({ incident_id: id, title: next.title, description: next.description, severity: next.severity, priority: next.priority, stage: next.stage, escalated: next.escalated ? 1 : 0, status: legacyStatus(next.stage, next.escalated), assignee_admin_id: next.assignee_admin_id, source_ip: next.source_ip, resolution_note: next.resolution_note, root_cause: next.root_cause, reached: ['containment', 'remediation'].includes(next.stage) ? 1 : 0, done: done ? 1 : 0, adminId });
    if (next.stage !== now.stage) addNote(id, adminId, 'status', `Stage changed from ${now.stage} to ${next.stage}.`);
    if (Boolean(next.escalated) !== Boolean(now.escalated)) addNote(id, adminId, 'status', next.escalated ? 'Escalated.' : 'Escalation removed.');
    for (const field of ['severity', 'priority']) if (next[field] !== now[field]) addNote(id, adminId, 'status', `${field[0].toUpperCase()}${field.slice(1)} changed from ${now[field]} to ${next[field]}.`);
    if (next.assignee_admin_id !== now.assignee_admin_id) addNote(id, adminId, 'status', `Assignment changed to ${next.assignee_admin_id ? db.prepare('SELECT username FROM admins WHERE admin_id=?').get(next.assignee_admin_id)?.username : 'nobody'}.`);
  })();
  if (next.assignee_admin_id && next.assignee_admin_id !== now.assignee_admin_id && next.assignee_admin_id !== adminId) notify({ target: next.assignee_admin_id, severity: next.severity, title: `Incident #${id} assigned to you`, body: next.title, link: `#/incidents/${id}` });
  publish(id, 'updated');
}

module.exports = { STAGES, TRANSITIONS, PRIORITIES, priorityFor, stageFromLegacy, addNote, get, create, attachAlert, update, publish };
