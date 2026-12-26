'use strict';

const express = require('express');
const db = require('../db');
const { requireAdmin, requireRole, checkCsrf } = require('../middleware/auth');
const { ROLES } = require('../utils/classify');
const { hashPassword } = require('../utils/security');
const { safeText } = require('../utils/text');
const { audit } = require('../utils/audit');
const { revokeSessions } = require('../utils/session_store');

const router = express.Router();
router.use(requireAdmin, requireRole('admin'));

function activeAdminCount(exceptId = 0) {
  return db.prepare("SELECT COUNT(*) total FROM admins WHERE role='admin' AND active=1 AND admin_id<>?").get(exceptId).total;
}

router.get('/', (_req, res) => {
  const users = db.prepare(`SELECT admin_id, username, display_name, role, active, created_at, last_login_utc
    FROM admins ORDER BY username`).all();
  res.json({ users });
});

router.post('/', checkCsrf, (req, res) => {
  const username = safeText(req.body.username, 32);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const role = ROLES.includes(req.body.role) ? req.body.role : '';
  const displayName = safeText(req.body.display_name, 64);
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(username)) return res.status(422).json({ error: 'Username must be 3-32 letters, numbers, dot, dash, or underscore.' });
  const length = Array.from(password).length;
  if (length < 12 || length > 200 || Buffer.byteLength(password, 'utf8') > 800) return res.status(422).json({ error: 'Password must contain 12-200 characters.' });
  if (!role) return res.status(422).json({ error: 'Choose a supported role.' });
  if (displayName && !/^[\p{L}\p{N} ._' -]{1,64}$/u.test(displayName)) return res.status(422).json({ error: 'Display name contains unsupported characters.' });
  try {
    const created = db.prepare('INSERT INTO admins (username, password_hash, role, display_name, active) VALUES (?,?,?,?,1)')
      .run(username, hashPassword(password), role, displayName || null);
    audit(req.session.adminId, 'user.create', username, role);
    res.json({ ok: true, admin_id: Number(created.lastInsertRowid), message: 'Operator account created.' });
  } catch (error) {
    if (String(error.message).includes('UNIQUE')) return res.status(409).json({ error: 'That username is already in use.' });
    throw error;
  }
});

router.patch('/:id', checkCsrf, (req, res) => {
  const id = Number(req.params.id);
  const user = Number.isSafeInteger(id) ? db.prepare('SELECT admin_id, username, display_name, role, active FROM admins WHERE admin_id=?').get(id) : null;
  if (!user) return res.status(404).json({ error: 'Operator not found.' });
  const role = req.body.role === undefined ? user.role : req.body.role;
  const active = req.body.active === undefined ? user.active : (req.body.active ? 1 : 0);
  if (!ROLES.includes(role)) return res.status(422).json({ error: 'Choose a supported role.' });
  if (user.role === 'admin' && user.active === 1 && (role !== 'admin' || active !== 1) && activeAdminCount(id) < 1) {
    return res.status(422).json({ error: 'Keep at least one active administrator.' });
  }
  if (id === Number(req.session.adminId) && (role !== 'admin' || active !== 1)) {
    return res.status(422).json({ error: 'You cannot remove your own administrator access while signed in.' });
  }
  const displayName = req.body.display_name === undefined ? undefined : safeText(req.body.display_name, 64);
  if (displayName && !/^[\p{L}\p{N} ._' -]{1,64}$/u.test(displayName)) return res.status(422).json({ error: 'Display name contains unsupported characters.' });
  const nextDisplayName = displayName === undefined ? user.display_name : (displayName || null);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (password) {
    const length = Array.from(password).length;
    if (length < 12 || length > 200 || Buffer.byteLength(password, 'utf8') > 800) return res.status(422).json({ error: 'Password must contain 12-200 characters.' });
  }
  if (password) {
    db.prepare('UPDATE admins SET role=?, active=?, display_name=?, password_hash=? WHERE admin_id=?')
      .run(role, active, nextDisplayName, hashPassword(password), id);
  } else {
    db.prepare('UPDATE admins SET role=?, active=?, display_name=? WHERE admin_id=?')
      .run(role, active, nextDisplayName, id);
  }
  if (password || !active || role !== user.role) revokeSessions(id, id === Number(req.session.adminId) ? req.sessionID : null);
  audit(req.session.adminId, 'user.update', user.username, `${role} active=${active}`);
  res.json({ ok: true, message: 'Operator updated.' });
});

module.exports = router;
