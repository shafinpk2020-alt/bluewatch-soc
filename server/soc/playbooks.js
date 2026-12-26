'use strict';

const db = require('../db');
const bus = require('./bus');
const incidents = require('./incidents');
const intel = require('./intel');
const { notify } = require('./notify');
const { SEVERITY } = require('./engine');
const { fail, json } = require('../utils/validate');

/*
 * Response automation. Safe actions run on their own. Disruptive actions ALWAYS stop for a person, whatever the playbook says,
 * and without an authorized integration they change nothing outside BlueWatch.
 */
const ACTIONS = {
  create_incident: { label: 'Create or link incident', disruptive: false },
  enrich_ip: { label: 'Enrich source IP', disruptive: false },
  notify_analysts: { label: 'Notify analysts', disruptive: false },
  notify_assignee: { label: 'Notify responsible analyst', disruptive: false },
  raise_risk: { label: 'Increase risk score', disruptive: false },
  escalate_tier: { label: 'Move alert to a higher tier', disruptive: false },
  block_ip: { label: 'Block source IP', disruptive: true },
  disable_account: { label: 'Disable account', disruptive: true },
  isolate_endpoint: { label: 'Isolate endpoint', disruptive: true }
};
const DEFAULTS = [
  ['PB-BRUTE-FORCE', 'Brute-force response', 'Opens an incident, enriches the source IP, notifies analysts, then asks for approval to block the source.', 'alert', ['BW-001', 'BW-002'], 'medium', ['create_incident', 'enrich_ip', 'notify_analysts', 'block_ip']],
  ['PB-SUSPICIOUS-LOGIN', 'Suspicious login investigation', 'Raises the risk score, opens an investigation and moves the alert to L2.', 'alert', ['BW-003', 'BW-011'], 'medium', [['raise_risk', { points: 10 }], 'create_incident', ['escalate_tier', { tier: 'L2' }], 'notify_analysts', 'disable_account']],
  ['PB-IOC-MATCH', 'Malicious indicator match', 'Raises the alert to high priority, enriches the address and notifies analysts.', 'alert', ['BW-008', 'BW-014'], 'medium', [['raise_risk', { points: 15 }], 'enrich_ip', 'create_incident', 'notify_analysts']],
  ['PB-CRITICAL-INCIDENT', 'Critical incident notification', 'Notifies the responsible analyst, or every L3 analyst when nobody is assigned.', 'incident', [], 'critical', ['notify_assignee']],
  ['PB-CONTAIN-HOST', 'Endpoint containment request', 'Started by an analyst. Asks for approval to isolate the endpoint on an alert.', 'manual', [], 'low', ['create_incident', 'isolate_endpoint', 'notify_analysts']]
];
const normalizeSteps = (steps) => steps.map((s) => (typeof s === 'string' ? { action: s, params: {} } : Array.isArray(s) ? { action: s[0], params: s[1] || {} } : { action: s.action, params: s.params || {} }));
for (const [id, name, description, type, rules, severity, steps] of DEFAULTS) db.prepare('INSERT OR IGNORE INTO playbooks (playbook_id,name,description,trigger_type,trigger_rules,min_severity,steps) VALUES (?,?,?,?,?,?,?)').run(id, name, description, type, JSON.stringify(rules), severity, JSON.stringify(normalizeSteps(steps)));

const present = (p) => ({ ...p, enabled: Boolean(p.enabled), trigger_rules: json(p.trigger_rules, []), steps: json(p.steps, []).map((s) => ({ ...s, label: ACTIONS[s.action]?.label || s.action, requires_approval: Boolean(ACTIONS[s.action]?.disruptive) })) });
const alertOf = (run) => (run.alert_id ? db.prepare('SELECT * FROM detection_alerts WHERE alert_id=?').get(run.alert_id) : null);

const handlers = {
  create_incident(run, alert) {
    const linked = db.prepare("SELECT i.incident_id FROM incident_alerts ia JOIN incidents i ON i.incident_id=ia.incident_id WHERE ia.alert_id=?").get(alert.alert_id);
    if (linked) { db.prepare('UPDATE playbook_runs SET incident_id=? WHERE run_id=?').run(linked.incident_id, run.run_id); return `Already part of incident #${linked.incident_id}.`; }
    // Alerts from the same source or on the same host within a day belong to one case, not several.
    const open = db.prepare(`SELECT i.incident_id FROM incidents i JOIN incident_alerts ia ON ia.incident_id=i.incident_id JOIN detection_alerts d ON d.alert_id=ia.alert_id
      WHERE i.stage NOT IN ('resolved','closed') AND i.data_origin=? AND ((d.src_ip IS NOT NULL AND d.src_ip=?) OR (d.username IS NOT NULL AND d.username=? AND d.hostname IS ?)) AND i.created_at>=datetime('now','-1 day') ORDER BY i.incident_id DESC LIMIT 1`).get(alert.data_origin, alert.src_ip, alert.username, alert.hostname);
    let id = open?.incident_id;
    if (id) { incidents.attachAlert(id, alert.alert_id); incidents.addNote(id, null, 'evidence', `Playbook linked alert ${alert.alert_uid}: ${alert.title}`); if (SEVERITY[alert.severity] > SEVERITY[incidents.get(id).severity]) incidents.update(id, { severity: alert.severity, priority: incidents.priorityFor(alert.severity) }, null, { enforce: false }); else incidents.publish(id, 'updated'); }
    else id = incidents.create({ title: alert.title, description: `Opened automatically from ${alert.alert_uid} (${alert.rule_id}). Heuristic detection: confirm before acting.`, severity: alert.severity, sourceIp: alert.src_ip, alertIds: [alert.alert_id], opened: `Incident opened by playbook ${run.playbook_id}.` });
    db.prepare('UPDATE playbook_runs SET incident_id=? WHERE run_id=?').run(id, run.run_id);
    return open ? `Linked to open incident #${id}.` : `Opened incident #${id}.`;
  },
  async enrich_ip(run, alert) {
    if (!alert.src_ip) return 'The alert has no source IP to enrich.';
    const r = await intel.lookup({ type: 'ip', value: alert.src_ip });
    const external = r.providers.filter((p) => p.status === 'ok').map((p) => `${p.name}: ${p.verdict.replaceAll('_', ' ')} (${p.score})`);
    const text = `${alert.src_ip}: ${r.local.events} local events, ${r.local.alerts.length} alerts${r.local.ioc ? ', listed as an IOC' : ''}. ${external.length ? external.join('; ') : 'No external reputation: provider not configured, unavailable or address not public.'}`;
    const incidentId = db.prepare('SELECT incident_id FROM playbook_runs WHERE run_id=?').get(run.run_id).incident_id;
    if (incidentId) incidents.addNote(incidentId, null, 'evidence', `Enrichment - ${text}`);
    return text;
  },
  notify_analysts(run, alert) { const n = notify({ target: 'alert.triage', severity: alert.severity, title: alert.title, body: `${alert.alert_uid} risk ${alert.risk_score}`, link: `#/alerts/${alert.alert_id}` }); return `Notified ${n} analyst(s) in the console.`; },
  notify_assignee(run) {
    const i = incidents.get(run.incident_id);
    const n = notify({ target: i.assignee_admin_id || 'incident.assign', severity: i.severity, title: `Critical incident #${i.incident_id}`, body: i.title, link: `#/incidents/${i.incident_id}` });
    return i.assignee_admin_id ? 'Notified the assigned analyst in the console.' : `No assignee: notified ${n} L3 analyst(s) and administrators.`;
  },
  raise_risk(run, alert, params) {
    const points = Math.min(30, Math.max(1, Number(params.points) || 10));
    const score = Math.min(100, alert.risk_score + points);
    const factors = [...json(alert.risk_factors, []), { factor: `Playbook ${run.playbook_id}`, points: score - alert.risk_score }];
    const severity = score >= 65 && SEVERITY[alert.severity] < 3 ? 'high' : alert.severity;
    db.prepare("UPDATE detection_alerts SET risk_score=?,risk_factors=?,severity=?,updated_at=datetime('now') WHERE alert_id=?").run(score, JSON.stringify(factors), severity, alert.alert_id);
    return `Risk score ${alert.risk_score} to ${score}${severity !== alert.severity ? `, severity raised to ${severity}` : ''}.`;
  },
  escalate_tier(run, alert, params) { const tier = params.tier === 'L3' ? 'L3' : 'L2'; db.prepare('UPDATE detection_alerts SET tier=? WHERE alert_id=?').run(tier, alert.alert_id); return `Alert moved to the ${tier} queue.`; },
  block_ip(run, alert, params, adminId) {
    if (!alert?.src_ip) return { status: 'not_executed', text: 'The alert has no source IP.' };
    db.prepare(`INSERT INTO blocked_ips (source_ip,reason,blocked_by,active) VALUES (?,?,?,1) ON CONFLICT(source_ip) DO UPDATE SET reason=excluded.reason,blocked_by=excluded.blocked_by,active=1,updated_at=datetime('now')`).run(alert.src_ip, `Approved in playbook run ${run.run_id} for ${alert.alert_uid}`, adminId);
    return `${alert.src_ip} added to the BlueWatch block list. No firewall integration is connected, so no traffic is blocked.`;
  },
  disable_account: (run, alert) => ({ status: 'not_executed', text: `Approved, but no identity provider is connected. Disable ${alert?.username || 'the account'} in your directory by hand.` }),
  isolate_endpoint: (run, alert) => ({ status: 'not_executed', text: `Approved, but no EDR is connected. Isolate ${alert?.hostname || 'the endpoint'} by hand.` })
};

function start(playbook, { alertId = null, incidentId = null, adminId = null }) {
  const runId = db.transaction(() => {
    const id = Number(db.prepare('INSERT INTO playbook_runs (playbook_id,alert_id,incident_id,started_by) VALUES (?,?,?,?)').run(playbook.playbook_id, alertId, incidentId, adminId).lastInsertRowid);
    playbook.steps.forEach((s, i) => db.prepare('INSERT INTO playbook_run_steps (run_id,position,action,params,requires_approval) VALUES (?,?,?,?,?)').run(id, i + 1, s.action, JSON.stringify(s.params || {}), ACTIONS[s.action].disruptive ? 1 : 0));
    return id;
  })();
  return advance(runId).then(() => runId);
}
async function execute(run, stepRow, adminId) {
  try {
    const out = await handlers[stepRow.action](run, alertOf(run), json(stepRow.params, {}), adminId);
    const result = typeof out === 'string' ? { status: 'done', text: out } : out;
    db.prepare("UPDATE playbook_run_steps SET status=?,output=?,finished_at=datetime('now') WHERE step_id=?").run(result.status, result.text, stepRow.step_id);
    return true;
  } catch (error) {
    db.prepare("UPDATE playbook_run_steps SET status='failed',output=?,finished_at=datetime('now') WHERE step_id=?").run(String(error.message).slice(0, 300), stepRow.step_id);
    return false;
  }
}
async function advance(runId) {
  let failed = false;
  for (;;) {
    const run = db.prepare('SELECT * FROM playbook_runs WHERE run_id=?').get(runId);
    const next = db.prepare("SELECT * FROM playbook_run_steps WHERE run_id=? AND status='pending' ORDER BY position LIMIT 1").get(runId);
    if (!next) {
      failed ||= Boolean(db.prepare("SELECT 1 FROM playbook_run_steps WHERE run_id=? AND status='failed'").get(runId));
      const rejected = db.prepare("SELECT 1 FROM playbook_run_steps WHERE run_id=? AND status='rejected'").get(runId);
      db.prepare("UPDATE playbook_runs SET status=?,finished_at=datetime('now') WHERE run_id=?").run(failed ? 'failed' : rejected ? 'rejected' : 'completed', runId);
      break;
    }
    if (next.requires_approval) {
      db.prepare("UPDATE playbook_run_steps SET status='awaiting_approval' WHERE step_id=?").run(next.step_id);
      db.prepare("UPDATE playbook_runs SET status='awaiting_approval' WHERE run_id=?").run(runId);
      const alert = alertOf(run);
      notify({ target: 'playbook.approve', severity: alert?.severity || 'high', title: `Approval needed: ${ACTIONS[next.action].label}`, body: alert?.title, link: '#/automation' });
      break;
    }
    await execute(run, next, run.started_by);
  }
  bus.emit('playbook', { run_id: runId });
}
/** Approve or reject the waiting step. Claiming the row first means two approvers cannot run it twice. */
async function decide(stepId, approve, adminId) {
  const claimed = db.prepare("UPDATE playbook_run_steps SET status=?,decided_by=?,decided_at=datetime('now'),finished_at=CASE WHEN ? THEN NULL ELSE datetime('now') END,output=? WHERE step_id=? AND status='awaiting_approval'")
    .run(approve ? 'skipped' : 'rejected', adminId, approve ? 1 : 0, approve ? null : 'Rejected by an analyst. Nothing was changed.', stepId);
  if (!claimed.changes) fail('That step is not waiting for approval.', 409);
  const row = db.prepare('SELECT * FROM playbook_run_steps WHERE step_id=?').get(stepId);
  const run = db.prepare('SELECT * FROM playbook_runs WHERE run_id=?').get(row.run_id);
  db.prepare("UPDATE playbook_runs SET status='running' WHERE run_id=?").run(run.run_id);
  if (approve) await execute(run, row, adminId);
  if (run.incident_id) incidents.addNote(run.incident_id, adminId, 'system', `${ACTIONS[row.action].label} ${approve ? 'approved' : 'rejected'}. ${db.prepare('SELECT output FROM playbook_run_steps WHERE step_id=?').get(stepId).output || ''}`);
  await advance(run.run_id);
  return { action: row.action, run_id: run.run_id };
}

const list = () => db.prepare('SELECT * FROM playbooks ORDER BY name').all().map(present);
const get = (id) => { const p = db.prepare('SELECT * FROM playbooks WHERE playbook_id=?').get(id); return p ? present(p) : fail('Playbook not found.', 404); };

// Runs are queued one at a time so that alerts from one attack find the incident the previous run opened.
let queue = Promise.resolve();
function trigger(type, severity, ruleId, ids) {
  for (const p of list()) {
    if (!p.enabled || p.trigger_type !== type || SEVERITY[severity] < SEVERITY[p.min_severity]) continue;
    if (p.trigger_rules.length && !p.trigger_rules.includes(ruleId)) continue;
    if (ids.incidentId && db.prepare('SELECT 1 FROM playbook_runs WHERE playbook_id=? AND incident_id=? AND alert_id IS NULL').get(p.playbook_id, ids.incidentId)) continue;
    queue = queue.then(() => start(p, ids)).catch((error) => console.error('[BlueWatch] playbook failed:', error.message));
  }
}
async function idle() { let seen; do { seen = queue; await seen; } while (seen !== queue); }
bus.on('alert', ({ kind, alert }) => { if (kind === 'created' && alert) trigger('alert', alert.severity, alert.rule_id, { alertId: alert.alert_id }); });
bus.on('incident', ({ incident }) => { if (incident.stage !== 'closed' && incident.stage !== 'resolved') trigger('incident', incident.severity, null, { incidentId: incident.incident_id }); });

module.exports = { ACTIONS, list, get, start, decide, normalizeSteps, idle };
