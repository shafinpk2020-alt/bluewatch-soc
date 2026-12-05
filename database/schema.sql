PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS admins (
  admin_id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_login_utc TEXT
);

CREATE TABLE IF NOT EXISTS login_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL CHECK(length(username) BETWEEN 1 AND 64),
  source_ip TEXT NOT NULL CHECK(length(source_ip) BETWEEN 2 AND 45),
  outcome TEXT NOT NULL CHECK(outcome IN ('success','failure')),
  event_source TEXT NOT NULL DEFAULT 'demo_simulator' CHECK(event_source IN ('sample_data','demo_simulator')),
  event_time TEXT NOT NULL DEFAULT (datetime('now')),
  simulated_by_admin_id INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS alerts (
  alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_key TEXT NOT NULL UNIQUE,
  username TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  first_event_id INTEGER NOT NULL REFERENCES login_events(event_id) ON DELETE CASCADE,
  last_event_id INTEGER NOT NULL REFERENCES login_events(event_id) ON DELETE CASCADE,
  first_seen_utc TEXT NOT NULL,
  last_seen_utc TEXT NOT NULL,
  failure_count INTEGER NOT NULL CHECK(failure_count >= 0),
  severity TEXT NOT NULL CHECK(severity IN ('low','medium','high')),
  status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','reviewing','resolved')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  resolved_at TEXT,
  resolved_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  resolution_note TEXT CHECK(resolution_note IS NULL OR length(resolution_note) <= 250)
);

CREATE TABLE IF NOT EXISTS system_settings (
  setting_key TEXT PRIMARY KEY,
  setting_value TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_event_time ON login_events(event_time);
CREATE INDEX IF NOT EXISTS idx_event_detection ON login_events(outcome,username,source_ip,event_time);
CREATE INDEX IF NOT EXISTS idx_alert_status_created ON alerts(status,created_at);

INSERT OR IGNORE INTO system_settings (setting_key,setting_value) VALUES ('failure_threshold','5');
INSERT OR IGNORE INTO system_settings (setting_key,setting_value) VALUES ('window_minutes','10');
INSERT OR IGNORE INTO system_settings (setting_key,setting_value) VALUES ('last_analyzer_run_utc','');

-- Operator role, display name, and active flag are added in server/db.js so existing admin rows are kept.

CREATE TABLE IF NOT EXISTS incidents (
  incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL CHECK(length(title) BETWEEN 4 AND 140),
  description TEXT CHECK(description IS NULL OR length(description) <= 2000),
  severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
  status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','investigating','escalated','resolved','closed')),
  assignee_admin_id INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  related_alert_id INTEGER UNIQUE REFERENCES alerts(alert_id) ON DELETE SET NULL,
  source_ip TEXT CHECK(source_ip IS NULL OR length(source_ip) BETWEEN 2 AND 45),
  created_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  resolved_at TEXT,
  resolved_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  resolution_note TEXT CHECK(resolution_note IS NULL OR length(resolution_note) <= 2000)
);

CREATE TABLE IF NOT EXISTS incident_notes (
  note_id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
  admin_id INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  kind TEXT NOT NULL DEFAULT 'note' CHECK(kind IN ('note','status','evidence','system')),
  body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 2000),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS incident_links (
  link_id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
  event_id INTEGER REFERENCES login_events(event_id) ON DELETE SET NULL,
  alert_id INTEGER REFERENCES alerts(alert_id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (event_id IS NOT NULL OR alert_id IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS blocked_ips (
  block_id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_ip TEXT NOT NULL UNIQUE,
  reason TEXT NOT NULL CHECK(length(reason) BETWEEN 4 AND 250),
  blocked_by INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
);

CREATE TABLE IF NOT EXISTS audit_log (
  audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_id INTEGER REFERENCES admins(admin_id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  target TEXT,
  detail TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_incident_status ON incidents(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_incident_notes ON incident_notes(incident_id, created_at);
CREATE INDEX IF NOT EXISTS idx_blocked_active ON blocked_ips(active, source_ip);
CREATE INDEX IF NOT EXISTS idx_event_ip ON login_events(source_ip, event_time);
