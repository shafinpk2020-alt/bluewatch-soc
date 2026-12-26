'use strict';

const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');
const config = require('./config');

const memory = process.env.DB_FILE === ':memory:';
if (!memory) fs.mkdirSync(path.dirname(config.databaseFile), { recursive: true });
const db = new Database(memory ? ':memory:' : config.databaseFile, { timeout: 5000 });
db.pragma('foreign_keys = ON');
db.pragma('journal_mode = WAL');
db.pragma('synchronous = NORMAL');

const readSql = (name) => fs.readFileSync(path.join(config.root, 'database', name), 'utf8');

function ensureColumn(table, column, definition) {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all().map((row) => row.name);
  if (!columns.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
}

// Additive, idempotent migrations. Existing rows are never deleted or rewritten destructively.
db.transaction(() => {
  db.exec(readSql('schema.sql'));
  ensureColumn('admins', 'role', "TEXT NOT NULL DEFAULT 'admin'");
  ensureColumn('admins', 'display_name', 'TEXT');
  ensureColumn('admins', 'active', 'INTEGER NOT NULL DEFAULT 1');
  db.prepare("UPDATE admins SET role='admin' WHERE role IS NULL OR trim(role)=''").run();
  db.prepare('UPDATE admins SET active=1 WHERE active IS NULL').run();

  const firstUpgrade = !db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='security_events'").get();
  db.exec(readSql('soc_schema.sql'));
  ensureColumn('incidents', 'stage', 'TEXT');
  ensureColumn('incidents', 'priority', 'TEXT');
  ensureColumn('incidents', 'escalated', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn('incidents', 'root_cause', 'TEXT');
  ensureColumn('incidents', 'triaged_at', 'TEXT');
  ensureColumn('incidents', 'contained_at', 'TEXT');
  ensureColumn('incidents', 'closed_at', 'TEXT');
  ensureColumn('incidents', 'data_origin', "TEXT NOT NULL DEFAULT 'collected'");
  db.exec(`UPDATE incidents SET escalated=1 WHERE stage IS NULL AND status='escalated';
    UPDATE incidents SET stage=CASE status WHEN 'new' THEN 'new' WHEN 'investigating' THEN 'investigation'
      WHEN 'escalated' THEN 'investigation' ELSE status END WHERE stage IS NULL;
    UPDATE incidents SET priority=CASE severity WHEN 'critical' THEN 'P1' WHEN 'high' THEN 'P2' WHEN 'medium' THEN 'P3' ELSE 'P4' END WHERE priority IS NULL;
    CREATE INDEX IF NOT EXISTS idx_incident_stage ON incidents(stage, priority);`);

  if (firstUpgrade) {
    db.exec(`INSERT INTO security_events (event_uid,event_time,ingested_at,source_type,category,action,outcome,severity,src_ip,username,message,data_origin,legacy_event_id)
      SELECT 'EVT-'||hex(randomblob(6)), event_time, event_time, event_source, 'authentication','login',outcome,
        CASE outcome WHEN 'failure' THEN 'low' ELSE 'info' END, source_ip, username,
        'Login '||outcome||' for '||username||' from '||source_ip, 'simulated', event_id FROM login_events;
      INSERT INTO detection_alerts (alert_uid,rule_id,group_key,title,category,severity,risk_score,src_ip,target_asset,username,techniques,evidence,event_count,first_seen,last_seen,detected_at,status,classification,closed_at,closed_by,closure_note,data_origin,legacy_alert_id)
      SELECT 'ALT-'||hex(randomblob(5)),'BW-000',incident_key,'Repeated failed sign-ins for '||username,'Credential Access',
        CASE WHEN severity='high' AND failure_count>=15 THEN 'critical' ELSE severity END,
        CASE WHEN severity='high' AND failure_count>=15 THEN 85 WHEN severity='high' THEN 65 WHEN severity='medium' THEN 45 ELSE 25 END,
        source_ip,username,username,'["T1110.001"]','{"detector":"analyzer.py"}',failure_count,first_seen_utc,last_seen_utc,created_at,
        CASE status WHEN 'resolved' THEN 'closed' WHEN 'reviewing' THEN 'acknowledged' ELSE 'new' END,
        CASE status WHEN 'resolved' THEN 'undetermined' END,resolved_at,resolved_by,resolution_note,'simulated',alert_id FROM alerts;
      INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id)
        SELECT i.incident_id, d.alert_id FROM incidents i JOIN detection_alerts d ON d.legacy_alert_id=i.related_alert_id;`);
  }
})();

module.exports = db;
