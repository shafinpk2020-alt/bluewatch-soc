'use strict';

const db = require('../db');
const endpoints = require('./endpoints');
const geo = require('./geo');
const { listRules } = require('./engine');

const ORIGINS = ['collected', 'simulated'];
const HEALTH_TYPES = "('new','acknowledged','investigating')";
const originSql = (origin, alias = '') => (ORIGINS.includes(origin) ? ` AND ${alias}data_origin='${origin}'` : '');
const minutesBetween = (a, b) => `(julianday(${b})-julianday(${a}))*1440`;

function buckets(rows, hours) {
  const daily = hours > 72, size = daily ? 86400000 : 3600000, n = daily ? Math.round(hours / 24) : hours;
  const map = new Map(rows.map((r) => [r.bucket, r]));
  const end = Math.floor(Date.now() / size) * size, out = [];
  for (let i = n - 1; i >= 0; i -= 1) {
    const key = new Date(end - i * size).toISOString().slice(0, daily ? 10 : 13).replace('T', ' ');
    const r = map.get(key);
    out.push({ bucket: key, total: r?.total || 0, failures: r?.failures || 0, alerts: 0 });
  }
  return { unit: daily ? 'day' : 'hour', points: out, format: daily ? '%Y-%m-%d' : '%Y-%m-%d %H' };
}
function summary({ hours = 24, origin = '' } = {}) {
  const since = `-${hours} hours`, o = originSql(origin);
  const format = hours > 72 ? '%Y-%m-%d' : '%Y-%m-%d %H';
  const events = db.prepare(`SELECT COUNT(*) total, COALESCE(SUM(data_origin='collected'),0) collected, COALESCE(SUM(data_origin='simulated'),0) simulated,
      COALESCE(SUM(category='authentication' AND outcome='failure'),0) failed_auth, COALESCE(SUM(category='network'),0) network,
      COALESCE(SUM(category='network' AND outcome='denied'),0) network_denied, COALESCE(SUM(CASE WHEN category='network' THEN bytes_out END),0) bytes_out
    FROM security_events WHERE event_time>=datetime('now',?)${o}`).get(since);
  const allTime = db.prepare(`SELECT COUNT(*) total, MAX(event_time) last_event, MAX(ingested_at) last_ingest FROM security_events WHERE 1=1${o}`).get();
  const timeline = buckets(db.prepare(`SELECT strftime('${format}',event_time) bucket, COUNT(*) total, SUM(outcome IN ('failure','denied')) failures FROM security_events WHERE event_time>=datetime('now',?)${o} GROUP BY bucket`).all(since), hours);
  for (const r of db.prepare(`SELECT strftime('${format}',last_seen) bucket, COUNT(*) total FROM detection_alerts WHERE last_seen>=datetime('now',?)${o} GROUP BY bucket`).all(since)) { const p = timeline.points.find((x) => x.bucket === r.bucket); if (p) p.alerts = r.total; }
  const severity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of db.prepare(`SELECT severity, COUNT(*) n FROM detection_alerts WHERE status IN ${HEALTH_TYPES}${o} GROUP BY severity`).all()) severity[r.severity] = r.n;
  const incidents = db.prepare(`SELECT COALESCE(SUM(stage NOT IN ('resolved','closed')),0) active, COALESCE(SUM(stage IN ('investigation','containment','remediation')),0) investigating, COALESCE(SUM(priority='P1' AND stage NOT IN ('resolved','closed')),0) p1 FROM incidents WHERE 1=1${o}`).get();
  const hosts = endpoints.list(origin);
  const countries = db.prepare(`SELECT country, COUNT(*) events, SUM(outcome IN ('failure','denied')) failures, COUNT(DISTINCT src_ip) sources, SUM(data_origin='simulated') simulated FROM security_events WHERE country IS NOT NULL AND event_time>=datetime('now',?)${o} GROUP BY country ORDER BY events DESC LIMIT 60`).all(since);
  return {
    generated_at: new Date().toISOString(), hours, origin: origin || 'all',
    events: { ...events, all_time: allTime.total, last_event: allTime.last_event, last_ingest: allTime.last_ingest },
    timeline: { unit: timeline.unit, points: timeline.points },
    alerts: { open: Object.values(severity).reduce((a, b) => a + b, 0), severity, detected: db.prepare(`SELECT COUNT(*) n FROM detection_alerts WHERE detected_at>=datetime('now',?)${o}`).get(since).n },
    top_rules: db.prepare(`SELECT rule_id, COUNT(*) alerts FROM detection_alerts WHERE detected_at>=datetime('now',?)${o} GROUP BY rule_id ORDER BY alerts DESC LIMIT 8`).all(since).map((r) => ({ ...r, name: listRules().find((x) => x.rule_id === r.rule_id)?.name || r.rule_id })),
    incidents,
    suspicious_ips: db.prepare(`SELECT s.src_ip, COUNT(*) events, SUM(s.outcome IN ('failure','denied')) failures, MAX(s.country) country, MAX(s.data_origin) data_origin, (SELECT COUNT(*) FROM detection_alerts d WHERE d.src_ip=s.src_ip AND d.data_origin=s.data_origin AND d.status<>'closed') open_alerts,
      EXISTS(SELECT 1 FROM iocs i WHERE i.type='ip' AND i.value=s.src_ip AND i.active=1) is_ioc FROM security_events s WHERE s.src_ip IS NOT NULL AND s.event_time>=datetime('now',?)${originSql(origin, 's.')} GROUP BY s.src_ip, s.data_origin HAVING open_alerts>0 OR is_ioc ORDER BY open_alerts DESC, failures DESC LIMIT 8`).all(since),
    categories: db.prepare(`SELECT category, COUNT(*) events FROM security_events WHERE event_time>=datetime('now',?)${o} GROUP BY category ORDER BY events DESC`).all(since),
    endpoints: { total: hosts.length, online: hosts.filter((h) => h.status === 'online').length, offline: hosts.filter((h) => h.status === 'offline').length, no_agent: hosts.filter((h) => h.status === 'no_agent').length, at_risk: hosts.filter((h) => h.risk.score >= 65).length },
    geography: { countries, located: countries.reduce((n, c) => n + c.events, 0), geoip: geo.status() },
    recent_alerts: db.prepare(`SELECT alert_id,alert_uid,rule_id,title,severity,risk_score,src_ip,target_asset,status,detected_at,data_origin FROM detection_alerts WHERE status<>'closed'${o} ORDER BY detected_at DESC, risk_score DESC, alert_id DESC LIMIT 8`).all(),
    recent_events: db.prepare(`SELECT event_id,event_time,source_type,category,action,outcome,severity,src_ip,username,hostname,message,data_origin FROM security_events WHERE 1=1${o} ORDER BY event_id DESC LIMIT 12`).all()
  };
}

/** Network records from firewalls, Zeek, Suricata and flow logs. */
function network({ hours = 24, origin = '' } = {}) {
  const since = `-${hours} hours`, w = `category='network' AND event_time>=datetime('now',?)${originSql(origin)}`;
  const top = (field, order = 'events') => db.prepare(`SELECT ${field} value, COUNT(*) events, SUM(outcome='denied') denied, COALESCE(SUM(bytes_out),0) bytes, MAX(data_origin) data_origin FROM security_events WHERE ${w} AND ${field} IS NOT NULL GROUP BY ${field} ORDER BY ${order} DESC LIMIT 10`).all(since);
  const timeline = buckets(db.prepare(`SELECT strftime('${hours > 72 ? '%Y-%m-%d' : '%Y-%m-%d %H'}',event_time) bucket, COUNT(*) total, SUM(outcome='denied') failures FROM security_events WHERE ${w} GROUP BY bucket`).all(since), hours);
  return {
    hours, summary: db.prepare(`SELECT COUNT(*) total, COALESCE(SUM(outcome='denied'),0) denied, COALESCE(SUM(action='ids_alert'),0) ids_alerts, COALESCE(SUM(bytes_out),0) bytes, COUNT(DISTINCT src_ip) sources, COUNT(DISTINCT dst_ip) destinations FROM security_events WHERE ${w}`).get(since),
    timeline: { unit: timeline.unit, points: timeline.points }, sources: top('src_ip', 'bytes DESC, events'), destinations: top('dst_ip', 'bytes DESC, events'), ports: top('dst_port'), protocols: top('protocol')
  };
}

/** Reports read stored rows only. The period and the data origin are part of every result. */
function report({ days = 7, origin = '' } = {}) {
  const since = `-${days} days`, o = originSql(origin), od = originSql(origin, 'd.'), oi = originSql(origin, 'i.');
  const one = (sql, ...args) => db.prepare(sql).get(...args);
  const all = (sql, ...args) => db.prepare(sql).all(...args);
  const period = one("SELECT datetime('now',?) start, datetime('now') end", since);
  const alerts = one(`SELECT COUNT(*) total, COALESCE(SUM(severity='critical'),0) critical, COALESCE(SUM(severity='high'),0) high, COALESCE(SUM(severity='medium'),0) medium, COALESCE(SUM(severity='low'),0) low,
      COALESCE(SUM(status='closed'),0) closed, COALESCE(SUM(classification='true_positive'),0) true_positive, COALESCE(SUM(classification='false_positive'),0) false_positive, COALESCE(SUM(classification='benign'),0) benign, COALESCE(SUM(classification='undetermined'),0) undetermined,
      AVG(${minutesBetween('detected_at', 'acknowledged_at')}) mtta, AVG(MAX(0,${minutesBetween('first_seen', 'detected_at')})) mttd, COUNT(acknowledged_at) acknowledged
    FROM detection_alerts WHERE detected_at>=datetime('now',?)${o}`, since);
  const response = one(`SELECT COUNT(*) resolved, AVG(${minutesBetween('created_at', 'resolved_at')}) mttr, AVG(${minutesBetween('created_at', 'contained_at')}) mttc FROM incidents WHERE resolved_at IS NOT NULL AND resolved_at>=datetime('now',?)${o}`, since);
  const judged = alerts.true_positive + alerts.false_positive + alerts.benign;
  const names = new Map(listRules().map((r) => [r.rule_id, r.name]));
  const num = (v) => (v === null ? null : Math.round(v * 10) / 10);
  return {
    days, origin: origin || 'all', period, generated_at: period.end,
    events: { ...one(`SELECT COUNT(*) total, COALESCE(SUM(data_origin='collected'),0) collected, COALESCE(SUM(data_origin='simulated'),0) simulated, COALESCE(SUM(category='authentication' AND outcome='failure'),0) failed_auth, COUNT(DISTINCT src_ip) sources, COUNT(DISTINCT hostname) hosts FROM security_events WHERE event_time>=datetime('now',?)${o}`, since) },
    alerts: { total: alerts.total, critical: alerts.critical, high: alerts.high, medium: alerts.medium, low: alerts.low, closed: alerts.closed, true_positive: alerts.true_positive, false_positive: alerts.false_positive, benign: alerts.benign, undetermined: alerts.undetermined },
    metrics: { mttd_minutes: num(alerts.mttd), mttd_sample: alerts.total, mtta_minutes: num(alerts.mtta), mtta_sample: alerts.acknowledged, mttr_minutes: num(response.mttr), mttr_sample: response.resolved, mttc_minutes: num(response.mttc), false_positive_rate: judged ? num(alerts.false_positive / judged * 100) : null, false_positive_sample: judged },
    definitions: { mttd: 'First event time to alert creation. Uploading old logs raises this value.', mttr: 'Incident opened to incident resolved, for incidents resolved in the period.', mtta: 'Alert creation to first acknowledgement.', false_positive_rate: 'False positives divided by alerts classified as true positive, false positive or benign.' },
    daily: all(`SELECT date(event_time) day, COUNT(*) events, SUM(outcome IN ('failure','denied')) failures FROM security_events WHERE event_time>=datetime('now',?)${o} GROUP BY day ORDER BY day`, since),
    daily_alerts: all(`SELECT date(detected_at) day, COUNT(*) alerts FROM detection_alerts WHERE detected_at>=datetime('now',?)${o} GROUP BY day ORDER BY day`, since),
    rules: all(`SELECT d.rule_id, COUNT(*) alerts, SUM(d.classification='true_positive') true_positive, SUM(d.classification='false_positive') false_positive, SUM(d.classification='benign') benign, SUM(d.status<>'closed') open, AVG(d.risk_score) risk FROM detection_alerts d WHERE d.detected_at>=datetime('now',?)${od} GROUP BY d.rule_id ORDER BY alerts DESC`, since)
      .map((r) => { const n = (r.true_positive || 0) + (r.false_positive || 0) + (r.benign || 0); return { rule_id: r.rule_id, name: names.get(r.rule_id) || r.rule_id, alerts: r.alerts, open: r.open || 0, true_positive: r.true_positive || 0, false_positive: r.false_positive || 0, benign: r.benign || 0, false_positive_rate: n ? num((r.false_positive || 0) / n * 100) : null, average_risk: Math.round(r.risk) }; }),
    top_sources: all(`SELECT src_ip, COUNT(*) alerts, MAX(risk_score) max_risk FROM detection_alerts WHERE src_ip IS NOT NULL AND detected_at>=datetime('now',?)${o} GROUP BY src_ip ORDER BY alerts DESC, max_risk DESC LIMIT 10`, since),
    critical_alerts: all(`SELECT d.alert_uid,d.title,d.severity,d.risk_score,d.status,d.classification,d.src_ip,d.target_asset,d.detected_at,d.data_origin,a.username assignee FROM detection_alerts d LEFT JOIN admins a ON a.admin_id=d.assignee_admin_id WHERE d.severity IN ('critical','high') AND d.detected_at>=datetime('now',?)${od} ORDER BY d.risk_score DESC, d.detected_at DESC LIMIT 100`, since),
    incidents: all(`SELECT i.incident_id,i.title,i.severity,i.priority,i.stage,i.created_at,i.resolved_at,i.resolution_note,i.data_origin,a.username assignee,(SELECT COUNT(*) FROM incident_alerts x WHERE x.incident_id=i.incident_id) alerts FROM incidents i LEFT JOIN admins a ON a.admin_id=i.assignee_admin_id WHERE i.created_at>=datetime('now',?)${oi} ORDER BY i.created_at DESC LIMIT 200`, since),
    workload: all(`SELECT a.username, a.role,
        (SELECT COUNT(*) FROM detection_alerts d WHERE d.assignee_admin_id=a.admin_id AND d.status<>'closed'${od}) open_alerts,
        (SELECT COUNT(*) FROM detection_alerts d WHERE d.closed_by=a.admin_id AND d.closed_at>=datetime('now',@s)${od}) alerts_closed,
        (SELECT COUNT(*) FROM incidents i WHERE i.assignee_admin_id=a.admin_id AND i.stage NOT IN ('resolved','closed')${oi}) open_incidents,
        (SELECT COUNT(*) FROM incidents i WHERE i.resolved_by=a.admin_id AND i.resolved_at>=datetime('now',@s)${oi}) incidents_resolved
      FROM admins a WHERE a.active=1 AND a.role<>'viewer' ORDER BY a.username`, { s: since })
  };
}
module.exports = { summary, network, report, ORIGINS };
