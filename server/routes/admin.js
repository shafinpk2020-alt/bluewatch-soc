'use strict';

const express = require('express');
const db = require('../db');
const { requireAdmin } = require('../middleware/auth');
const { buildSoc, displayBand } = require('../utils/metrics');
const { CRITICAL_FAILURES } = require('../utils/classify');

const router = express.Router();
router.use(requireAdmin);

router.get('/',(_req,res) => {
  const today = db.prepare("SELECT COUNT(*) total FROM login_events WHERE event_time >= date('now')").get().total;
  const failures = db.prepare("SELECT COUNT(*) total FROM login_events WHERE outcome='failure' AND event_time >= date('now')").get().total;
  const open = db.prepare("SELECT COUNT(*) total FROM alerts WHERE status <> 'resolved'").get().total;
  const all = db.prepare('SELECT COUNT(*) total FROM login_events').get().total;
  const trend = db.prepare(`SELECT date(event_time) day_utc, COUNT(*) event_count,
      SUM(outcome='failure') failures, SUM(outcome='success') successes
    FROM login_events WHERE event_time >= datetime('now','-6 days') GROUP BY date(event_time) ORDER BY day_utc`).all();
  const recent = db.prepare(`SELECT alert_id,severity,username,source_ip,failure_count,first_seen_utc,last_seen_utc,status,
      CASE WHEN severity='high' AND failure_count>=? THEN 'critical' ELSE severity END AS display_band
    FROM alerts ORDER BY created_at DESC, alert_id DESC LIMIT 6`).all(CRITICAL_FAILURES);
  res.json({
    stats:{ events_today:today,failures_today:failures,unresolved_alerts:open,total_events:all },
    trend,
    recent_alerts:recent.map((row) => ({ ...row, display_band: row.display_band || displayBand(row.severity, row.failure_count) })),
    soc: buildSoc()
  });
});

module.exports = router;
