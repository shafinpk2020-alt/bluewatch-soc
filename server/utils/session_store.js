'use strict';

const crypto = require('node:crypto');
const session = require('express-session');
const db = require('../db');

// Sessions live in SQLite so a restart does not sign everyone out. Session IDs are stored hashed.
const hash = (sid) => crypto.createHash('sha256').update(sid).digest('hex');
const DEFAULT_TTL = 2 * 60 * 60 * 1000;

class SqliteStore extends session.Store {
  constructor() {
    super();
    this.read = db.prepare('SELECT data FROM sessions WHERE sid_hash=? AND expires_at>?');
    this.write = db.prepare(`INSERT INTO sessions (sid_hash,admin_id,data,expires_at) VALUES (?,?,?,?)
      ON CONFLICT(sid_hash) DO UPDATE SET admin_id=excluded.admin_id,data=excluded.data,expires_at=excluded.expires_at`);
    this.remove = db.prepare('DELETE FROM sessions WHERE sid_hash=?');
    this.prune = db.prepare('DELETE FROM sessions WHERE expires_at<=?');
    this.timer = setInterval(() => { try { this.prune.run(Date.now()); } catch { /* database closing */ } }, 10 * 60 * 1000);
    this.timer.unref();
  }
  run(callback, work) {
    let result;
    try { result = work(); } catch (error) { return callback?.(error); }
    callback?.(null, result);
  }
  get(sid, callback) { this.run(callback, () => { const row = this.read.get(hash(sid), Date.now()); return row ? JSON.parse(row.data) : null; }); }
  set(sid, value, callback) {
    this.run(callback, () => {
      const expires = value.cookie?.expires ? new Date(value.cookie.expires).getTime() : Date.now() + DEFAULT_TTL;
      this.write.run(hash(sid), value.adminId || null, JSON.stringify(value), expires);
    });
  }
  touch(sid, value, callback) { this.set(sid, value, callback); }
  destroy(sid, callback) { this.run(callback, () => { this.remove.run(hash(sid)); }); }
}

function revokeSessions(adminId, exceptSid) {
  db.prepare('DELETE FROM sessions WHERE admin_id=? AND sid_hash<>?').run(adminId, exceptSid ? hash(exceptSid) : '');
}
module.exports = { SqliteStore, revokeSessions };
