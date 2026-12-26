'use strict';

const crypto = require('node:crypto');
const db = require('../db');
const bus = require('./bus');
const engine = require('./engine');
const geo = require('./geo');
const { FIELDS, parsePayload } = require('./parsers');

const columns = ['event_uid', ...FIELDS, 'source_type', 'raw', 'data_origin', 'batch_id', 'dedupe_hash'];
const insertEvent = db.prepare(`INSERT OR IGNORE INTO security_events (${columns.join(',')}) VALUES (${columns.map((c) => `@${c}`).join(',')})`);
const upsertEndpoint = db.prepare(`INSERT INTO endpoints (hostname,data_origin,ip_address,last_event_at) VALUES (?,?,NULL,?)
  ON CONFLICT(hostname,data_origin) DO UPDATE SET last_event_at=MAX(COALESCE(last_event_at,''),excluded.last_event_at)`);

function publish(ids) {
  if (!ids.length) return;
  const recent = db.prepare(`SELECT event_id,event_time,source_type,category,action,outcome,severity,src_ip,username,hostname,message,data_origin FROM security_events WHERE event_id IN (SELECT value FROM json_each(?)) ORDER BY event_id DESC LIMIT 10`).all(JSON.stringify(ids.slice(-10)));
  bus.emit('events', { count: ids.length, recent });
}
function detectOver(ids) {
  if (!ids.length) return { created: [], updated: [], errors: [] };
  const range = db.prepare('SELECT MIN(event_time) f, MAX(event_time) t FROM security_events WHERE event_id BETWEEN ? AND ?').get(Math.min(...ids), Math.max(...ids));
  return engine.run({ from: range.f, to: range.t });
}

/** Parse -> normalize -> de-duplicate -> store -> detect. Used by the API, agents, uploads and the demo loader alike. */
function ingest({ sourceType, payload, origin, label = null, adminId = null, keyId = null, offsetMinutes = 0, hostname = null, detect = true }) {
  const parsed = parsePayload(sourceType, payload, { offsetMinutes, hostname });
  const seen = new Map();
  const ids = [];
  let duplicates = 0;
  const batchId = db.transaction(() => {
    const batch = Number(db.prepare('INSERT INTO ingest_batches (source_type,data_origin,label,received,rejected,errors,admin_id,key_id) VALUES (?,?,?,?,?,?,?,?)')
      .run(sourceType, origin, label, parsed.received, parsed.errors.length, parsed.errors.length ? JSON.stringify(parsed.errors.slice(0, 20)) : null, adminId, keyId).lastInsertRowid);
    const hosts = new Map();
    for (const { record, raw } of parsed.records) {
      // Identical lines inside one upload are real repeats; the same upload sent twice is not. The occurrence number tells them apart.
      const base = `${origin}|${sourceType}|${record.event_time}|${record.hostname || ''}|${raw}`;
      const nth = (seen.get(base) || 0) + 1;
      seen.set(base, nth);
      const result = insertEvent.run({ ...record, country: record.country || geo.country(record.src_ip, origin), event_uid: `EVT-${crypto.randomBytes(6).toString('hex').toUpperCase()}`, source_type: sourceType, raw, data_origin: origin, batch_id: batch, dedupe_hash: crypto.createHash('sha256').update(`${base}|${nth}`).digest('hex') });
      if (!result.changes) { duplicates += 1; continue; }
      ids.push(Number(result.lastInsertRowid));
      if (record.hostname && (!hosts.has(record.hostname) || hosts.get(record.hostname) < record.event_time)) hosts.set(record.hostname, record.event_time);
    }
    for (const [host, time] of hosts) upsertEndpoint.run(host, origin, time);
    db.prepare('UPDATE ingest_batches SET accepted=?, duplicates=? WHERE batch_id=?').run(ids.length, duplicates, batch);
    return batch;
  })();
  publish(ids);
  const detection = detect ? detectOver(ids) : { created: [], updated: [] };
  return { batch_id: batchId, received: parsed.received, accepted: ids.length, duplicates, rejected: parsed.errors.length, errors: parsed.errors.slice(0, 20), alerts_created: detection.created.length, alerts_updated: detection.updated.length };
}

/** Called after a legacy login_events insert; the database trigger has already mirrored the row. */
function afterLegacyInsert(legacyId) {
  const row = db.prepare('SELECT event_id, src_ip FROM security_events WHERE legacy_event_id=?').get(legacyId);
  if (!row) return;
  db.prepare('UPDATE security_events SET country=? WHERE event_id=?').run(geo.country(row.src_ip, 'simulated'), row.event_id);
  publish([row.event_id]);
  detectOver([row.event_id]);
}

/** BlueWatch's own sign-ins are genuine telemetry and go through the same pipeline. */
function recordOwnLogin({ username, ip, success }) {
  try {
    ingest({ sourceType: 'authentication', origin: 'collected', label: 'BlueWatch console', payload: [{ timestamp: new Date().toISOString(), username, src_ip: ip, outcome: success ? 'success' : 'failure', hostname: 'bluewatch-console', event_code: crypto.randomUUID().slice(0, 8), message: `BlueWatch console sign-in ${success ? 'succeeded' : 'failed'} for ${username}` }] });
  } catch (error) { console.error('[BlueWatch] own sign-in could not be recorded:', error.message); }
}

module.exports = { ingest, afterLegacyInsert, recordOwnLogin };
