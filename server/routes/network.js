'use strict';

const express = require('express');
const { requireAdmin } = require('../middleware/auth');
const { hourlyActivity, sinceHours, addressContext } = require('../utils/metrics');
const db = require('../db');

const router = express.Router();
router.use(requireAdmin);

router.get('/', (req, res) => {
  const hours = [1, 24, 168].includes(Number(req.query.hours)) ? Number(req.query.hours) : 24;
  const since = sinceHours(hours);
  const summary = db.prepare(`SELECT COUNT(*) total, SUM(outcome='failure') failures, SUM(outcome='success') successes,
      COUNT(DISTINCT source_ip) sources FROM login_events WHERE event_time>=?`).get(since);
  const bySource = db.prepare(`SELECT event_source source, COUNT(*) total FROM login_events WHERE event_time>=? GROUP BY event_source`).all(since);
  const blockedSet = new Set(db.prepare('SELECT source_ip FROM blocked_ips WHERE active=1').all().map((r) => r.source_ip));
  const flows = db.prepare(`SELECT event_id, event_time, username, source_ip, outcome, event_source
    FROM login_events WHERE event_time>=? ORDER BY event_time DESC, event_id DESC LIMIT 100`).all(since);
  res.json({
    data_origin: 'local_sqlite',
    hours,
    traffic_unit: 'authentication_events',
    destination: {
      recorded: false,
      service: 'BlueWatch authentication',
      displayed_address: '127.0.0.1',
      note: 'Login events do not store a destination address or byte counts. The chart counts authentication events received by this local application.'
    },
    summary: {
      total: Number(summary.total || 0),
      failures: Number(summary.failures || 0),
      successes: Number(summary.successes || 0),
      sources: Number(summary.sources || 0)
    },
    by_source: bySource.map((row) => ({ source: row.source, total: Number(row.total) })),
    hourly: hourlyActivity(hours),
    flows: flows.map((row) => ({
      ...row,
      destination_address: null,
      is_blocked: blockedSet.has(row.source_ip),
      address_context: addressContext(row.source_ip)
    }))
  });
});

module.exports = router;
