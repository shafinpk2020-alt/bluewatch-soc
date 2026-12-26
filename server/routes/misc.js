'use strict';

const express = require('express');
const db = require('../db');
const { requireAdmin, checkCsrf } = require('../middleware/auth');
const { CRITICAL_FAILURES } = require('../utils/classify');

const router = express.Router();

router.get('/health', (_req, res) => {
  try {
    db.prepare('SELECT 1').get();
    res.json({ status: 'ok', app: 'BlueWatch SOC', storage: 'SQLite' });
  } catch {
    res.status(503).json({ status: 'degraded', app: 'BlueWatch SOC', storage: 'SQLite' });
  }
});

router.get('/notifications', requireAdmin, (_req, res) => {
  const alerts = db.prepare(`SELECT alert_id, username, source_ip, severity, failure_count, status, last_seen_utc, created_at,
      CASE WHEN severity='high' AND failure_count>=? THEN 'critical' ELSE severity END AS display_band
    FROM alerts WHERE status<>'resolved'
    ORDER BY CASE status WHEN 'new' THEN 0 ELSE 1 END,
      CASE WHEN severity='high' AND failure_count>=? THEN 0 WHEN severity='high' THEN 1 WHEN severity='medium' THEN 2 ELSE 3 END,
      created_at DESC LIMIT 12`).all(CRITICAL_FAILURES, CRITICAL_FAILURES);
  const incidents = db.prepare(`SELECT incident_id, title, severity, status, source_ip, updated_at
    FROM incidents WHERE status IN ('new','escalated','investigating')
    ORDER BY CASE status WHEN 'escalated' THEN 0 WHEN 'new' THEN 1 ELSE 2 END, updated_at DESC LIMIT 8`).all();
  const counts = {
    new_alerts: db.prepare("SELECT COUNT(*) total FROM alerts WHERE status='new'").get().total,
    open_alerts: db.prepare("SELECT COUNT(*) total FROM alerts WHERE status<>'resolved'").get().total,
    escalated_incidents: db.prepare("SELECT COUNT(*) total FROM incidents WHERE status='escalated'").get().total,
    open_incidents: db.prepare("SELECT COUNT(*) total FROM incidents WHERE status NOT IN ('resolved','closed')").get().total
  };
  const inbox = db.prepare('SELECT notification_id,severity,title,body,link,read_at,created_at FROM notifications WHERE admin_id=? ORDER BY notification_id DESC LIMIT 30').all(_req.session.adminId);
  counts.unread = db.prepare('SELECT COUNT(*) total FROM notifications WHERE admin_id=? AND read_at IS NULL').get(_req.session.adminId).total;
  counts.queue_new = db.prepare("SELECT COUNT(*) total FROM detection_alerts WHERE status='new'").get().total;
  res.json({ data_origin: 'local_sqlite', inbox, counts, alerts, incidents });
});

router.post('/notifications/read', requireAdmin, checkCsrf, (req, res) => {
  db.prepare("UPDATE notifications SET read_at=datetime('now') WHERE admin_id=? AND read_at IS NULL").run(req.session.adminId);
  res.json({ ok: true });
});

module.exports = router;
