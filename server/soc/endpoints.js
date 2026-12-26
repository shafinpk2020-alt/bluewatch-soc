'use strict';

const db = require('../db');
const { SEVERITY } = require('./engine');
const ONLINE_MINUTES = 3;

/** Connection state comes only from agent heartbeats. A host known only from logs is never shown as online. */
function status(row, now = Date.now()) {
  if (!row.last_heartbeat) return 'no_agent';
  const age = (now - Date.parse(`${row.last_heartbeat.replace(' ', 'T')}Z`)) / 60000;
  return age <= ONLINE_MINUTES ? 'online' : 'offline';
}
/** Open alerts on the host: the worst one sets the level and each other one adds a little. */
function risk(hostname, origin) {
  const alerts = db.prepare("SELECT risk_score,severity FROM detection_alerts WHERE hostname=? AND data_origin=? AND status<>'closed' ORDER BY risk_score DESC LIMIT 50").all(hostname, origin);
  if (!alerts.length) return { score: 0, open_alerts: 0 };
  return { score: Math.min(100, alerts[0].risk_score + alerts.slice(1).reduce((n, a) => n + SEVERITY[a.severity], 0)), open_alerts: alerts.length };
}
function list(origin) {
  const rows = db.prepare(`SELECT e.*, (SELECT COUNT(*) FROM security_events s WHERE s.hostname=e.hostname AND s.data_origin=e.data_origin AND s.event_time>=datetime('now','-1 day')) events_24h
    FROM endpoints e ${origin ? 'WHERE e.data_origin=?' : ''} ORDER BY e.hostname`).all(...(origin ? [origin] : []));
  return rows.map((r) => ({ ...r, metrics: r.metrics ? JSON.parse(r.metrics) : null, status: status(r), risk: risk(r.hostname, r.data_origin) })).sort((a, b) => b.risk.score - a.risk.score);
}
module.exports = { list, status, risk, ONLINE_MINUTES };
