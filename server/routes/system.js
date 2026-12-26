'use strict';

const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const db = require('../db');
const config = require('../config');
const { requireAdmin } = require('../middleware/auth');
const { getRule } = require('../utils/metrics');

const router = express.Router();
router.use(requireAdmin);

router.get('/', (_req, res) => {
  const file = config.databaseFile;
  const stat = fs.statSync(file);
  const quick = db.pragma('quick_check');
  const quickValue = quick[0]?.quick_check || quick[0] || 'unknown';
  const journal = db.pragma('journal_mode', { simple: true });
  const counts = {
    events: db.prepare('SELECT COUNT(*) total FROM login_events').get().total,
    alerts: db.prepare('SELECT COUNT(*) total FROM alerts').get().total,
    open_alerts: db.prepare("SELECT COUNT(*) total FROM alerts WHERE status<>'resolved'").get().total,
    incidents: db.prepare('SELECT COUNT(*) total FROM incidents').get().total,
    blocked: db.prepare('SELECT COUNT(*) total FROM blocked_ips WHERE active=1').get().total
  };
  const sources = db.prepare('SELECT event_source source, COUNT(*) total FROM login_events GROUP BY event_source').all();
  const roles = db.prepare('SELECT role, COUNT(*) total FROM admins GROUP BY role').all();
  const activity = db.prepare(`SELECT a.audit_id, a.created_at, a.action, a.target, a.detail, admins.username
    FROM audit_log a LEFT JOIN admins ON admins.admin_id=a.admin_id ORDER BY a.audit_id DESC LIMIT 12`).all();
  res.json({
    status: String(quickValue) === 'ok' ? 'operational' : 'degraded',
    database: {
      file_name: path.basename(file),
      bytes: stat.size,
      journal_mode: journal,
      quick_check: quickValue,
      foreign_keys: db.pragma('foreign_keys', { simple: true })
    },
    process: { node: process.version, uptime_seconds: Math.round(process.uptime()), host: config.host, port: config.port },
    session_store: 'sqlite',
    analyzer: getRule(),
    counts,
    sources,
    roles,
    activity,
    notes: [
      'Health values are read from this Node process and the local SQLite file.',
      'Sessions are stored in SQLite with hashed identifiers and expire two hours after sign-in.',
      'The server listens on the configured loopback address unless HOST is changed.'
    ]
  });
});

module.exports = router;
