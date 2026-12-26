'use strict';

const express = require('express');
const net = require('node:net');
const db = require('../db');
const { requireAdmin, checkCsrf, requirePermission } = require('../middleware/auth');
const { addressContext } = require('../utils/classify');
const { safeText, validNote } = require('../utils/text');
const { audit } = require('../utils/audit');

const router = express.Router();
router.use(requireAdmin);

const unavailable = { status: 'unavailable', provider: null, note: 'No external reputation feed is connected.' };

router.get('/', (_req, res) => {
  const addresses = db.prepare(`SELECT source_ip,
      SUM(outcome='failure') failures, SUM(outcome='success') successes, COUNT(*) events,
      COUNT(DISTINCT username) accounts, MIN(event_time) first_seen, MAX(event_time) last_seen,
      (SELECT COUNT(*) FROM alerts a WHERE a.source_ip=login_events.source_ip AND a.status<>'resolved') open_alerts
    FROM login_events GROUP BY source_ip ORDER BY failures DESC, source_ip LIMIT 200`).all();
  const blocks = db.prepare(`SELECT b.block_id, b.source_ip, b.reason, b.active, b.created_at, b.updated_at, a.username AS blocked_by
    FROM blocked_ips b LEFT JOIN admins a ON a.admin_id=b.blocked_by ORDER BY b.updated_at DESC`).all();
  const blocked = new Map(blocks.map((row) => [row.source_ip, row]));
  res.json({
    data_origin: 'local_sqlite',
    reputation: unavailable,
    addresses: addresses.map((row) => ({
      source_ip: row.source_ip,
      failures: Number(row.failures || 0),
      successes: Number(row.successes || 0),
      events: Number(row.events || 0),
      accounts: Number(row.accounts || 0),
      first_seen: row.first_seen,
      last_seen: row.last_seen,
      open_alerts: Number(row.open_alerts || 0),
      local_block: blocked.get(row.source_ip)?.active ? 'blocked' : 'not_blocked',
      reputation: unavailable,
      geo: { status: 'unavailable', note: addressContext(row.source_ip) }
    })),
    blocks
  });
});

router.get('/:ip', (req, res) => {
  const sourceIp = safeText(req.params.ip, 45);
  if (!net.isIP(sourceIp)) return res.status(404).json({ error: 'Valid IP address required.' });
  const summary = db.prepare(`SELECT COUNT(*) events, SUM(outcome='failure') failures, SUM(outcome='success') successes,
      COUNT(DISTINCT username) accounts, MIN(event_time) first_seen, MAX(event_time) last_seen
    FROM login_events WHERE source_ip=?`).get(sourceIp);
  const block = db.prepare(`SELECT b.*, a.username AS blocked_by_username
    FROM blocked_ips b LEFT JOIN admins a ON a.admin_id=b.blocked_by WHERE b.source_ip=?`).get(sourceIp);
  const alerts = db.prepare(`SELECT alert_id, username, severity, failure_count, status, first_seen_utc, last_seen_utc, created_at
    FROM alerts WHERE source_ip=? ORDER BY created_at DESC LIMIT 20`).all(sourceIp);
  const incidents = db.prepare(`SELECT incident_id, title, severity, status, created_at
    FROM incidents WHERE source_ip=? ORDER BY created_at DESC LIMIT 20`).all(sourceIp);
  const events = db.prepare(`SELECT event_id, username, outcome, event_source, event_time
    FROM login_events WHERE source_ip=? ORDER BY event_time DESC, event_id DESC LIMIT 25`).all(sourceIp);
  res.json({
    data_origin: 'local_sqlite',
    source_ip: sourceIp,
    summary: {
      events: Number(summary?.events || 0),
      failures: Number(summary?.failures || 0),
      successes: Number(summary?.successes || 0),
      accounts: Number(summary?.accounts || 0),
      first_seen: summary?.first_seen || '',
      last_seen: summary?.last_seen || ''
    },
    reputation: unavailable,
    geo: { status: 'unavailable', note: addressContext(sourceIp) },
    block: block || null,
    alerts,
    incidents,
    events
  });
});

router.post('/block', checkCsrf, requirePermission('response.block'), (req, res) => {
  const sourceIp = safeText(req.body.source_ip, 45);
  const reason = safeText(req.body.reason, 250);
  if (!net.isIP(sourceIp)) return res.status(422).json({ error: 'Enter a valid IPv4 or IPv6 address.' });
  if (!validNote(reason, 4, 250)) return res.status(422).json({ error: 'Block reason must contain 4-250 characters.' });
  db.prepare(`INSERT INTO blocked_ips (source_ip, reason, blocked_by, active) VALUES (?,?,?,1)
    ON CONFLICT(source_ip) DO UPDATE SET reason=excluded.reason, blocked_by=excluded.blocked_by, active=1, updated_at=datetime('now')`)
    .run(sourceIp, reason, req.session.adminId);
  audit(req.session.adminId, 'ip.block', sourceIp, reason);
  res.json({ ok: true, message: 'IP address blocked in this local console. This does not change a firewall.' });
});

router.post('/unblock', checkCsrf, requirePermission('response.block'), (req, res) => {
  const sourceIp = safeText(req.body.source_ip, 45);
  if (!net.isIP(sourceIp)) return res.status(422).json({ error: 'Enter a valid IP address.' });
  const result = db.prepare("UPDATE blocked_ips SET active=0, updated_at=datetime('now') WHERE source_ip=? AND active=1").run(sourceIp);
  if (!result.changes) return res.status(404).json({ error: 'That IP is not currently blocked.' });
  audit(req.session.adminId, 'ip.unblock', sourceIp, 'Local block lifted');
  res.json({ ok: true, message: 'Local block lifted.' });
});

module.exports = router;
