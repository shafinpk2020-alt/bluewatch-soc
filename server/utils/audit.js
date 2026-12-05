'use strict';

const db = require('../db');

function audit(adminId, action, target, detail) {
  const text = detail == null ? null : Array.from(String(detail)).slice(0, 300).join('');
  db.prepare('INSERT INTO audit_log (admin_id, action, target, detail) VALUES (?,?,?,?)')
    .run(adminId || null, String(action).slice(0, 80), target == null ? null : String(target).slice(0, 140), text);
}

module.exports = { audit };
