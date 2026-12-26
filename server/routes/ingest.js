'use strict';

const crypto = require('node:crypto');
const express = require('express');
const db = require('../db');
const { ingest } = require('../soc/pipeline');
const { SOURCE_TYPES } = require('../soc/parsers');
const { requireAdmin, requirePermission, checkCsrf } = require('../middleware/auth');
const { rateLimit } = require('../middleware/rate_limit');
const { audit } = require('../utils/audit');
const v = require('../utils/validate');

const router = express.Router();
const hashKey = (key) => crypto.createHash('sha256').update(key).digest('hex');

/** Agents and collectors use X-API-Key. People use their session, a CSRF token and the log.ingest permission. */
function authorize(req, res, next) {
  const key = req.get('X-API-Key');
  if (key) {
    const row = db.prepare('SELECT key_id,name FROM ingest_keys WHERE key_hash=? AND active=1').get(hashKey(key));
    if (!row) return res.status(401).json({ error: 'The ingestion key is not valid.' });
    db.prepare("UPDATE ingest_keys SET last_used_at=datetime('now') WHERE key_id=?").run(row.key_id);
    req.ingestKey = row;
    return next();
  }
  requirePermission('log.ingest')(req, res, (error) => (error ? next(error) : checkCsrf(req, res, next)));
}
const limiter = rateLimit({ max: 240, key: (req) => req.get('X-API-Key') ? `key:${hashKey(req.get('X-API-Key'))}` : req.ip, message: 'Ingestion rate limit reached. Send larger batches less often.' });
const parsers = [express.json({ limit: '5mb', strict: true, type: ['application/json'] }), express.text({ limit: '5mb', type: ['text/*', 'application/x-ndjson', 'application/xml'] })];

router.get('/sources', requireAdmin, (_req, res) => res.json({ sources: Object.entries(SOURCE_TYPES).map(([id, name]) => ({ id, name })) }));
router.get('/batches', requireAdmin, (_req, res) => {
  res.json({ batches: db.prepare(`SELECT b.*, a.username, k.name key_name FROM ingest_batches b LEFT JOIN admins a ON a.admin_id=b.admin_id LEFT JOIN ingest_keys k ON k.key_id=b.key_id
    WHERE COALESCE(b.label,'') NOT IN ('Live simulation','BlueWatch console') ORDER BY b.batch_id DESC LIMIT 100`).all().map((b) => ({ ...b, errors: v.json(b.errors, []) })) });
});

router.post('/heartbeat', limiter, authorize, parsers, (req, res) => {
  if (!req.ingestKey) return res.status(403).json({ error: 'Heartbeats need an ingestion key.' });
  const hostname = v.text(req.body?.hostname, 'Hostname', { max: 128, pattern: /^[\w.-]+$/ });
  const metrics = {};
  for (const name of ['uptime_seconds', 'memory_used_percent', 'load_percent', 'disk_used_percent']) if (Number.isFinite(req.body.metrics?.[name])) metrics[name] = Math.max(0, Math.round(req.body.metrics[name]));
  db.prepare(`INSERT INTO endpoints (hostname,data_origin,os,ip_address,agent_version,last_heartbeat,metrics) VALUES (?,'collected',?,?,?,datetime('now'),?)
    ON CONFLICT(hostname,data_origin) DO UPDATE SET os=excluded.os,ip_address=excluded.ip_address,agent_version=excluded.agent_version,last_heartbeat=excluded.last_heartbeat,metrics=excluded.metrics`)
    .run(hostname, v.text(req.body.os, 'Operating system', { max: 128, optional: true }), v.ip(req.body.ip_address, 'IP address', true), v.text(req.body.agent_version, 'Agent version', { max: 32, optional: true }), JSON.stringify(metrics));
  res.json({ ok: true });
});

router.post('/:source', limiter, authorize, parsers, (req, res) => {
  const sourceType = v.oneOf(req.params.source, 'Source type', Object.keys(SOURCE_TYPES));
  const empty = req.body === undefined || req.body === null || (typeof req.body === 'string' && !req.body.trim());
  if (empty) return res.status(422).json({ error: 'Send log records in the request body as text or JSON.' });
  const result = ingest({
    sourceType, payload: req.body, origin: v.oneOf(req.query.origin, 'Origin', ['collected', 'simulated'], 'collected'), adminId: req.ingestKey ? null : req.session.adminId, keyId: req.ingestKey?.key_id || null,
    label: v.text(req.query.label, 'Label', { max: 80, optional: true }) || req.ingestKey?.name || null, offsetMinutes: v.integer(req.query.offset_minutes, 'Time zone offset', -720, 840, 0), hostname: v.text(req.query.hostname, 'Hostname', { max: 128, optional: true })
  });
  if (!req.ingestKey) audit(req.session.adminId, 'log.ingest', sourceType, `${result.accepted} accepted, ${result.rejected} rejected`);
  res.status(result.accepted || result.duplicates ? 200 : 422).json({ ok: Boolean(result.accepted || result.duplicates), ...result, ...(result.accepted || result.duplicates ? {} : { error: `No records were accepted. ${result.errors[0]?.reason || ''}`.trim() }) });
});

function createKey(name, adminId) {
  const key = `bw_${crypto.randomBytes(24).toString('base64url')}`;
  const id = Number(db.prepare('INSERT INTO ingest_keys (name,key_prefix,key_hash,created_by) VALUES (?,?,?,?)').run(name, key.slice(0, 8), hashKey(key), adminId).lastInsertRowid);
  return { key_id: id, key };
}
module.exports = router;
module.exports.createKey = createKey;
