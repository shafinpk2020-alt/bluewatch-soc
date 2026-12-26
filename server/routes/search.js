'use strict';

const express = require('express');
const db = require('../db');
const { requireAdmin } = require('../middleware/auth');
const { CRITICAL_FAILURES } = require('../utils/classify');
const { safeText } = require('../utils/text');

const router = express.Router();
router.use(requireAdmin);

function likeTerm(value) {
  return `%${value.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;
}

router.get('/', (req, res) => {
  const q = safeText(req.query.q, 80);
  if (!q || q.length < 2) {
    return res.json({ query: q, events: [], alerts: [], incidents: [], ips: [], data_origin: 'local_sqlite' });
  }
  const term = likeTerm(q);
  const events = db.prepare(`SELECT event_id, username, source_ip, outcome, event_source, event_time
    FROM login_events WHERE username LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\'
    ORDER BY event_time DESC, event_id DESC LIMIT 6`).all(term, term);
  const alerts = db.prepare(`SELECT alert_id, username, source_ip, severity, failure_count, status, last_seen_utc,
      CASE WHEN severity='high' AND failure_count>=? THEN 'critical' ELSE severity END AS display_band
    FROM alerts WHERE username LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\'
    ORDER BY created_at DESC, alert_id DESC LIMIT 6`).all(CRITICAL_FAILURES, term, term);
  const incidents = db.prepare(`SELECT incident_id, title, severity, status, source_ip, updated_at
    FROM incidents WHERE title LIKE ? ESCAPE '\\' OR COALESCE(description,'') LIKE ? ESCAPE '\\' OR COALESCE(source_ip,'') LIKE ? ESCAPE '\\'
    ORDER BY updated_at DESC, incident_id DESC LIMIT 6`).all(term, term, term);
  const ips = db.prepare(`SELECT source_ip, COUNT(*) events, SUM(outcome='failure') failures,
      EXISTS(SELECT 1 FROM blocked_ips b WHERE b.source_ip=login_events.source_ip AND b.active=1) is_blocked
    FROM login_events WHERE source_ip LIKE ? ESCAPE '\\'
    GROUP BY source_ip ORDER BY failures DESC LIMIT 6`).all(term);

  const detections = db.prepare(`SELECT alert_id, alert_uid, title, severity, status, data_origin FROM detection_alerts
    WHERE title LIKE ? ESCAPE '\\' OR src_ip LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR hostname LIKE ? ESCAPE '\\' OR alert_uid LIKE ? ESCAPE '\\'
    ORDER BY risk_score DESC LIMIT 6`).all(term, term, term, term, term);
  const endpoints = db.prepare("SELECT endpoint_id, hostname, data_origin FROM endpoints WHERE hostname LIKE ? ESCAPE '\\' LIMIT 4").all(term);
  res.json({
    query: q,
    detections,
    endpoints,
    data_origin: 'local_sqlite',
    events,
    alerts,
    incidents,
    ips: ips.map((row) => ({ ...row, events: Number(row.events), failures: Number(row.failures), is_blocked: Boolean(row.is_blocked) }))
  });
});

module.exports = router;
