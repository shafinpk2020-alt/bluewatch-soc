'use strict';

const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');
const config = require('./config');

fs.mkdirSync(path.dirname(config.databaseFile), { recursive: true });
const db = new Database(config.databaseFile, { timeout: 5000 });
db.pragma('foreign_keys = ON');
db.pragma('journal_mode = WAL');
db.exec(fs.readFileSync(path.join(config.root, 'database', 'schema.sql'), 'utf8'));

function ensureColumn(table, column, statement) {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all().map((row) => row.name);
  if (!columns.includes(column)) db.exec(statement);
}

ensureColumn('admins', 'role', "ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'");
ensureColumn('admins', 'display_name', 'ALTER TABLE admins ADD COLUMN display_name TEXT');
ensureColumn('admins', 'active', 'ALTER TABLE admins ADD COLUMN active INTEGER NOT NULL DEFAULT 1');
db.prepare("UPDATE admins SET role='admin' WHERE role IS NULL OR trim(role)=''").run();
db.prepare('UPDATE admins SET active=1 WHERE active IS NULL').run();

module.exports = db;
