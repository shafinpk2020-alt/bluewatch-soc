-- BlueWatch SOC platform schema (v3). Additive: the v2 tables in schema.sql are kept and mirrored, never rewritten.

CREATE TABLE IF NOT EXISTS ingest_keys (
  key_id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL CHECK(length(name) BETWEEN 3 AND 64),
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
  created_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS ingest_batches (
  batch_id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_type TEXT NOT NULL,
  data_origin TEXT NOT NULL CHECK(data_origin IN ('collected','simulated')),
  label TEXT,
  received INTEGER NOT NULL DEFAULT 0,
  accepted INTEGER NOT NULL DEFAULT 0,
  duplicates INTEGER NOT NULL DEFAULT 0,
  rejected INTEGER NOT NULL DEFAULT 0,
  errors TEXT,
  admin_id INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  key_id INTEGER REFERENCES ingest_keys(key_id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS security_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid TEXT NOT NULL UNIQUE,
  event_time TEXT NOT NULL,
  ingested_at TEXT NOT NULL DEFAULT (datetime('now')),
  source_type TEXT NOT NULL,
  category TEXT NOT NULL,
  action TEXT NOT NULL,
  outcome TEXT NOT NULL DEFAULT 'unknown' CHECK(outcome IN ('success','failure','denied','allowed','unknown')),
  severity TEXT NOT NULL DEFAULT 'info' CHECK(severity IN ('critical','high','medium','low','info')),
  src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, protocol TEXT,
  username TEXT COLLATE NOCASE, hostname TEXT COLLATE NOCASE,
  process_name TEXT, command_line TEXT, parent_process TEXT,
  file_path TEXT, file_hash TEXT, domain TEXT,
  url TEXT, http_method TEXT, http_status INTEGER, user_agent TEXT,
  bytes_out INTEGER, country TEXT, event_code TEXT,
  message TEXT, raw TEXT,
  data_origin TEXT NOT NULL CHECK(data_origin IN ('collected','simulated')),
  batch_id INTEGER REFERENCES ingest_batches(batch_id) ON DELETE SET NULL,
  legacy_event_id INTEGER UNIQUE REFERENCES login_events(event_id) ON DELETE CASCADE,
  dedupe_hash TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_se_time ON security_events(event_time);
CREATE INDEX IF NOT EXISTS idx_se_cat_time ON security_events(category, event_time);
CREATE INDEX IF NOT EXISTS idx_se_src ON security_events(src_ip, event_time);
CREATE INDEX IF NOT EXISTS idx_se_dst ON security_events(dst_ip, event_time);
CREATE INDEX IF NOT EXISTS idx_se_user ON security_events(username, event_time);
CREATE INDEX IF NOT EXISTS idx_se_host ON security_events(hostname, event_time);
CREATE INDEX IF NOT EXISTS idx_se_hash ON security_events(file_hash) WHERE file_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_se_origin ON security_events(data_origin, event_time);

CREATE TABLE IF NOT EXISTS detection_rules (
  rule_id TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
  params TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS detection_alerts (
  alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_uid TEXT NOT NULL UNIQUE,
  rule_id TEXT NOT NULL,
  group_key TEXT NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
  risk_score INTEGER NOT NULL CHECK(risk_score BETWEEN 0 AND 100),
  risk_factors TEXT NOT NULL DEFAULT '[]',
  src_ip TEXT, target_asset TEXT, username TEXT, hostname TEXT,
  techniques TEXT NOT NULL DEFAULT '[]',
  evidence TEXT NOT NULL DEFAULT '{}',
  event_count INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  detected_at TEXT NOT NULL DEFAULT (datetime('now')),
  status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','acknowledged','investigating','closed')),
  classification TEXT CHECK(classification IS NULL OR classification IN ('true_positive','false_positive','benign','undetermined')),
  tier TEXT NOT NULL DEFAULT 'L1' CHECK(tier IN ('L1','L2','L3')),
  assignee_admin_id INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  acknowledged_at TEXT, closed_at TEXT,
  closed_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  closure_note TEXT,
  data_origin TEXT NOT NULL CHECK(data_origin IN ('collected','simulated')),
  legacy_alert_id INTEGER UNIQUE REFERENCES alerts(alert_id) ON DELETE CASCADE,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_da_status ON detection_alerts(status, severity, detected_at);
CREATE INDEX IF NOT EXISTS idx_da_group ON detection_alerts(rule_id, group_key, last_seen);
CREATE INDEX IF NOT EXISTS idx_da_detected ON detection_alerts(detected_at);
CREATE INDEX IF NOT EXISTS idx_da_src ON detection_alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_da_host ON detection_alerts(hostname);

CREATE TABLE IF NOT EXISTS alert_events (
  alert_id INTEGER NOT NULL REFERENCES detection_alerts(alert_id) ON DELETE CASCADE,
  event_id INTEGER NOT NULL REFERENCES security_events(event_id) ON DELETE CASCADE,
  PRIMARY KEY (alert_id, event_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_ae_event ON alert_events(event_id);

CREATE TABLE IF NOT EXISTS alert_notes (
  note_id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL REFERENCES detection_alerts(alert_id) ON DELETE CASCADE,
  admin_id INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS incident_alerts (
  incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
  alert_id INTEGER NOT NULL REFERENCES detection_alerts(alert_id) ON DELETE CASCADE,
  added_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (incident_id, alert_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_ia_alert ON incident_alerts(alert_id);

CREATE TABLE IF NOT EXISTS incident_evidence (
  evidence_id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('event','ioc','file','log','other')),
  reference TEXT NOT NULL,
  description TEXT NOT NULL,
  sha256 TEXT,
  snapshot TEXT,
  added_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_evidence_inc ON incident_evidence(incident_id);

CREATE TABLE IF NOT EXISTS iocs (
  ioc_id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL CHECK(type IN ('ip','domain','hash','url')),
  value TEXT NOT NULL,
  threat_type TEXT NOT NULL DEFAULT 'unspecified',
  severity TEXT NOT NULL DEFAULT 'high' CHECK(severity IN ('critical','high','medium','low')),
  confidence INTEGER NOT NULL DEFAULT 70 CHECK(confidence BETWEEN 0 AND 100),
  source TEXT NOT NULL DEFAULT 'manual',
  description TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
  expires_at TEXT,
  data_origin TEXT NOT NULL DEFAULT 'collected' CHECK(data_origin IN ('collected','simulated')),
  created_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(type, value)
);

CREATE TABLE IF NOT EXISTS intel_lookups (
  lookup_id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL, value TEXT NOT NULL,
  provider TEXT NOT NULL,
  verdict TEXT NOT NULL,
  score INTEGER,
  detail TEXT NOT NULL DEFAULT '{}',
  admin_id INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_lookup_value ON intel_lookups(type, value, provider, created_at);

CREATE TABLE IF NOT EXISTS intel_feeds (
  feed_id TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0,
  last_sync_at TEXT, last_status TEXT, last_count INTEGER
);

CREATE TABLE IF NOT EXISTS endpoints (
  endpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
  hostname TEXT NOT NULL COLLATE NOCASE,
  data_origin TEXT NOT NULL CHECK(data_origin IN ('collected','simulated')),
  os TEXT, ip_address TEXT, agent_version TEXT,
  last_heartbeat TEXT,
  metrics TEXT,
  criticality TEXT NOT NULL DEFAULT 'medium' CHECK(criticality IN ('critical','high','medium','low')),
  first_seen TEXT NOT NULL DEFAULT (datetime('now')),
  last_event_at TEXT,
  UNIQUE(hostname, data_origin)
);

CREATE TABLE IF NOT EXISTS saved_queries (
  query_id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, query TEXT NOT NULL, description TEXT, hours INTEGER NOT NULL DEFAULT 168,
  shared INTEGER NOT NULL DEFAULT 1,
  admin_id INTEGER REFERENCES admins(admin_id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS hunt_history (
  hunt_id INTEGER PRIMARY KEY AUTOINCREMENT,
  query TEXT NOT NULL, hours INTEGER, results INTEGER NOT NULL, duration_ms INTEGER,
  admin_id INTEGER REFERENCES admins(admin_id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS playbooks (
  playbook_id TEXT PRIMARY KEY,
  name TEXT NOT NULL, description TEXT NOT NULL,
  trigger_type TEXT NOT NULL CHECK(trigger_type IN ('alert','incident','manual')),
  trigger_rules TEXT NOT NULL DEFAULT '[]',
  min_severity TEXT NOT NULL DEFAULT 'low' CHECK(min_severity IN ('critical','high','medium','low')),
  steps TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  updated_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS playbook_runs (
  run_id INTEGER PRIMARY KEY AUTOINCREMENT,
  playbook_id TEXT NOT NULL REFERENCES playbooks(playbook_id) ON DELETE CASCADE,
  alert_id INTEGER REFERENCES detection_alerts(alert_id) ON DELETE CASCADE,
  incident_id INTEGER REFERENCES incidents(incident_id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'running' CHECK(status IN ('running','awaiting_approval','completed','rejected','failed')),
  started_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_pr_status ON playbook_runs(status, started_at);
CREATE TABLE IF NOT EXISTS playbook_run_steps (
  step_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES playbook_runs(run_id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  action TEXT NOT NULL, params TEXT NOT NULL DEFAULT '{}',
  requires_approval INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','awaiting_approval','done','not_executed','rejected','failed','skipped')),
  output TEXT,
  decided_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  decided_at TEXT, finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_prs_run ON playbook_run_steps(run_id, position);

CREATE TABLE IF NOT EXISTS notifications (
  notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_id INTEGER NOT NULL REFERENCES admins(admin_id) ON DELETE CASCADE,
  severity TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL, body TEXT, link TEXT,
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_notif_admin ON notifications(admin_id, read_at, created_at);

CREATE TABLE IF NOT EXISTS sessions (
  sid_hash TEXT PRIMARY KEY,
  admin_id INTEGER,
  data TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(created_at);

INSERT OR IGNORE INTO system_settings (setting_key,setting_value) VALUES ('retention_days','0');

-- Every login_events row (seed, API or simulator) is mirrored into the unified event store.
CREATE TRIGGER IF NOT EXISTS trg_login_event_mirror AFTER INSERT ON login_events
BEGIN
  INSERT INTO security_events (event_uid,event_time,source_type,category,action,outcome,severity,src_ip,username,message,data_origin,legacy_event_id)
  VALUES ('EVT-'||hex(randomblob(6)), NEW.event_time, NEW.event_source, 'authentication', 'login', NEW.outcome,
    CASE NEW.outcome WHEN 'failure' THEN 'low' ELSE 'info' END, NEW.source_ip, NEW.username,
    'Login '||NEW.outcome||' for '||NEW.username||' from '||NEW.source_ip, 'simulated', NEW.event_id);
END;

-- Alerts written by the original Python analyzer appear in the unified queue as rule BW-000.
CREATE TRIGGER IF NOT EXISTS trg_legacy_alert_insert AFTER INSERT ON alerts
BEGIN
  INSERT INTO detection_alerts (alert_uid,rule_id,group_key,title,category,severity,risk_score,src_ip,target_asset,username,techniques,evidence,event_count,first_seen,last_seen,status,data_origin,legacy_alert_id)
  VALUES ('ALT-'||hex(randomblob(5)),'BW-000',NEW.incident_key,'Repeated failed sign-ins for '||NEW.username,'Credential Access',
    CASE WHEN NEW.severity='high' AND NEW.failure_count>=15 THEN 'critical' ELSE NEW.severity END,
    CASE WHEN NEW.severity='high' AND NEW.failure_count>=15 THEN 85 WHEN NEW.severity='high' THEN 65 WHEN NEW.severity='medium' THEN 45 ELSE 25 END,
    NEW.source_ip,NEW.username,NEW.username,'["T1110.001"]','{"detector":"analyzer.py"}',NEW.failure_count,NEW.first_seen_utc,NEW.last_seen_utc,
    CASE NEW.status WHEN 'resolved' THEN 'closed' WHEN 'reviewing' THEN 'acknowledged' ELSE 'new' END,'simulated',NEW.alert_id);
  INSERT INTO alert_events (alert_id,event_id)
    SELECT d.alert_id, s.event_id FROM detection_alerts d JOIN security_events s
      ON s.username=NEW.username AND s.src_ip=NEW.source_ip AND s.outcome='failure' AND s.legacy_event_id IS NOT NULL
      AND s.event_time BETWEEN NEW.first_seen_utc AND NEW.last_seen_utc
    WHERE d.legacy_alert_id=NEW.alert_id;
END;
CREATE TRIGGER IF NOT EXISTS trg_legacy_alert_update AFTER UPDATE ON alerts
BEGIN
  UPDATE detection_alerts SET event_count=NEW.failure_count, last_seen=NEW.last_seen_utc,
    severity=CASE WHEN NEW.severity='high' AND NEW.failure_count>=15 THEN 'critical' ELSE NEW.severity END,
    updated_at=datetime('now') WHERE legacy_alert_id=NEW.alert_id;
  UPDATE detection_alerts SET
    status=CASE NEW.status WHEN 'resolved' THEN 'closed' WHEN 'reviewing' THEN 'acknowledged' ELSE 'new' END,
    classification=CASE WHEN NEW.status='resolved' THEN COALESCE(classification,'undetermined') ELSE NULL END,
    acknowledged_at=CASE WHEN NEW.status='new' THEN NULL ELSE COALESCE(acknowledged_at,datetime('now')) END,
    closed_at=NEW.resolved_at, closed_by=NEW.resolved_by, closure_note=NEW.resolution_note
    WHERE legacy_alert_id=NEW.alert_id AND NEW.status<>OLD.status;
END;
