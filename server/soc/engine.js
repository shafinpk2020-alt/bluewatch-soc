'use strict';

const crypto = require('node:crypto');
const db = require('../db');
const bus = require('./bus');
const { isPublic } = require('./geo');
const { RULES, describe, defaults } = require('./rules');
const { json } = require('../utils/validate');

const SEVERITY = { low: 1, medium: 2, high: 3, critical: 4 };
const BASE_RISK = { low: 25, medium: 45, high: 65, critical: 82 };
const uid = (prefix) => `${prefix}-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;

for (const [ruleId, rule] of Object.entries(RULES)) {
  db.prepare('INSERT OR IGNORE INTO detection_rules (rule_id,severity,params) VALUES (?,?,?)').run(ruleId, rule.severity, JSON.stringify(defaults(rule)));
}
db.prepare("INSERT OR IGNORE INTO detection_rules (rule_id,severity) VALUES ('BW-000','medium')").run();

function listRules() {
  return db.prepare('SELECT * FROM detection_rules ORDER BY rule_id').all().filter((row) => describe(row.rule_id)).map((row) => {
    const rule = describe(row.rule_id);
    return { rule_id: row.rule_id, name: rule.name, category: rule.category, description: rule.description, techniques: rule.techniques, steps: rule.steps,
      enabled: Boolean(row.enabled), severity: row.severity, params: { ...defaults(rule), ...json(row.params, {}) }, param_specs: rule.params, updated_at: row.updated_at, legacy: row.rule_id === 'BW-000' };
  });
}

/** Explainable 0-100 score. Every point added is recorded so an analyst can see why. */
function scoreRisk(candidate, severity, iocHit) {
  const factors = [{ factor: `${severity} severity`, points: BASE_RISK[severity] }];
  if (iocHit) factors.push({ factor: 'Source or destination matches an active IOC', points: 10 });
  const host = candidate.hostname && db.prepare('SELECT criticality FROM endpoints WHERE hostname=? AND data_origin=?').get(candidate.hostname, candidate.events[0].data_origin);
  if (host && ['critical', 'high'].includes(host.criticality)) factors.push({ factor: `${host.criticality} asset`, points: host.criticality === 'critical' ? 8 : 5 });
  const other = db.prepare("SELECT COUNT(DISTINCT rule_id) n FROM detection_alerts WHERE data_origin=? AND rule_id NOT IN (?, 'BW-000') AND detected_at>=datetime('now','-7 days') AND ((src_ip IS NOT NULL AND src_ip=?) OR (hostname IS NOT NULL AND hostname=?))")
    .get(candidate.events[0].data_origin, candidate.ruleId, candidate.srcIp, candidate.hostname).n;
  if (other) factors.push({ factor: `${other} other rule(s) fired on this source or host in 7 days`, points: Math.min(10, other * 3) });
  return { score: Math.min(100, factors.reduce((n, f) => n + f.points, 0)), factors };
}

const linkEvent = db.prepare('INSERT OR IGNORE INTO alert_events (alert_id,event_id) VALUES (?,?)');
function store(candidate, rule, settings, iocs) {
  const { events } = candidate;
  const origin = events[0].data_origin;
  const groupKey = `${origin}|${candidate.key}`.slice(0, 400);
  const linked = new Set(db.prepare('SELECT ae.event_id FROM alert_events ae JOIN detection_alerts d ON d.alert_id=ae.alert_id WHERE d.rule_id=? AND d.group_key=?').all(candidate.ruleId, groupKey).map((r) => r.event_id));
  const fresh = events.filter((e) => !linked.has(e.event_id));
  if (!fresh.length) return null;
  const windowMinutes = settings.params.window_minutes || 60;
  const first = events[0].event_time, last = events.at(-1).event_time;
  const severity = candidate.severity || settings.severity;
  const iocHit = events.some((e) => iocs.has(`ip:${e.src_ip}`) || iocs.has(`ip:${e.dst_ip}`));
  const open = db.prepare(`SELECT * FROM detection_alerts WHERE rule_id=? AND group_key=? AND status<>'closed'
    AND last_seen>=datetime(?, ?) AND first_seen<=datetime(?, ?) ORDER BY alert_id DESC LIMIT 1`).get(candidate.ruleId, groupKey, first, `-${windowMinutes} minutes`, last, `+${windowMinutes} minutes`);
  const evidence = JSON.stringify(candidate.evidence || {});
  if (open) {
    for (const e of fresh) linkEvent.run(open.alert_id, e.event_id);
    const nextSeverity = SEVERITY[severity] > SEVERITY[open.severity] ? severity : open.severity;
    const risk = scoreRisk(candidate, nextSeverity, iocHit);
    db.prepare(`UPDATE detection_alerts SET title=?,severity=?,risk_score=MAX(risk_score,?),risk_factors=?,evidence=?,event_count=(SELECT COUNT(*) FROM alert_events WHERE alert_id=?),
      first_seen=MIN(first_seen,?),last_seen=MAX(last_seen,?),updated_at=datetime('now') WHERE alert_id=?`).run(candidate.title.slice(0, 200), nextSeverity, risk.score, JSON.stringify(risk.factors), evidence, open.alert_id, first, last, open.alert_id);
    return { alertId: open.alert_id, created: false };
  }
  if (fresh.length < (candidate.minFresh || 1)) return null;
  const risk = scoreRisk(candidate, severity, iocHit);
  const row = db.prepare(`INSERT INTO detection_alerts (alert_uid,rule_id,group_key,title,category,severity,risk_score,risk_factors,src_ip,target_asset,username,hostname,techniques,evidence,event_count,first_seen,last_seen,data_origin)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(uid('ALT'), candidate.ruleId, groupKey, candidate.title.slice(0, 200), rule.category, severity, risk.score, JSON.stringify(risk.factors), candidate.srcIp, candidate.target, candidate.username, candidate.hostname,
    JSON.stringify(candidate.techniques || rule.techniques), evidence, fresh.length, fresh[0].event_time, fresh.at(-1).event_time, origin);
  const alertId = Number(row.lastInsertRowid);
  for (const e of fresh) linkEvent.run(alertId, e.event_id);
  return { alertId, created: true };
}

/** Evaluates every enabled rule over [from, to] in event time. Safe to run repeatedly: events already on an alert are not alerted again. */
function run({ from, to, ruleId = null } = {}) {
  const started = Date.now();
  const iocs = new Map(db.prepare("SELECT * FROM iocs WHERE active=1 AND (expires_at IS NULL OR expires_at>datetime('now'))").all().map((i) => [`${i.type}:${i.value}`, i]));
  const created = [], updated = [], errors = [];
  for (const settings of listRules()) {
    if (!settings.enabled || settings.legacy || (ruleId && settings.rule_id !== ruleId)) continue;
    const rule = RULES[settings.rule_id];
    const evaluate = (origin) => rule.evaluate({
      severity: settings.severity,
      select: (where, padMinutes) => db.prepare(`SELECT * FROM security_events WHERE ${where} AND data_origin=? AND event_time>=datetime(?, ?) AND event_time<=datetime(?, ?) ORDER BY event_time, event_id LIMIT 50000`)
        .all(origin, from, `-${padMinutes} minutes`, to, `+${padMinutes} minutes`),
      all: (sql, ...args) => db.prepare(sql).all(...args),
      ioc: (type, value) => (value ? iocs.get(`${type}:${String(value).toLowerCase()}`) : undefined),
      internal: (ip) => Boolean(ip) && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|f[cd])/i.test(ip) && !isPublic(ip)
    }, settings.params);
    try {
      db.transaction(() => {
        for (const origin of ['collected', 'simulated']) for (const candidate of evaluate(origin)) {
          const result = store({ ...candidate, ruleId: settings.rule_id }, rule, settings, iocs);
          if (result) (result.created ? created : updated).push(result.alertId);
        }
      })();
    } catch (error) { errors.push({ rule_id: settings.rule_id, error: error.message }); console.error(`[BlueWatch] rule ${settings.rule_id} failed:`, error.message); }
  }
  db.prepare("INSERT INTO system_settings (setting_key,setting_value) VALUES ('last_engine_run_utc',datetime('now')) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value, updated_at=datetime('now')").run();
  const read = db.prepare('SELECT alert_id,alert_uid,rule_id,title,severity,risk_score,src_ip,target_asset,data_origin,detected_at FROM detection_alerts WHERE alert_id=?');
  for (const alertId of new Set(created)) bus.emit('alert', { kind: 'created', alert: read.get(alertId) });
  for (const alertId of new Set(updated)) bus.emit('alert', { kind: 'updated', alert: read.get(alertId) });
  return { created: [...new Set(created)], updated: [...new Set(updated)], errors, duration_ms: Date.now() - started };
}

module.exports = { run, listRules, uid, SEVERITY };
