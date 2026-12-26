'use strict';

const express = require('express');
const crypto = require('node:crypto');
const db = require('../db');
const { hashPassword,verifyPassword } = require('../utils/security');
const { issueCsrf,checkCsrf,loginLimit,recordFailedLogin,clearFailedLogins,requireAdmin,regenerateSession,saveSession } = require('../middleware/auth');
const { audit } = require('../utils/audit');
const { revokeSessions } = require('../utils/session_store');
const { ROLE_PERMISSIONS, ROLE_LABELS } = require('../soc/permissions');
const { recordOwnLogin } = require('../soc/pipeline');

const router = express.Router();
const dummyHash = hashPassword('BlueWatch non-existent account timing value');

router.get('/csrf',(req,res) => res.json({ csrfToken:issueCsrf(req) }));
router.post('/login',checkCsrf,loginLimit,async (req,res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(username) || !password || Buffer.byteLength(password,'utf8') > 800) return res.status(400).json({ error:'Enter a valid admin username and password.' });
  const admin = db.prepare('SELECT admin_id,username,password_hash,role,active FROM admins WHERE username=? LIMIT 1').get(username);
  const valid = verifyPassword(password,admin?.password_hash || dummyHash);
  if (!admin || !valid || Number(admin.active) === 0) {
    recordFailedLogin(req.loginLimitKey);
    audit(admin?.admin_id || null, 'auth.login.failure', username, req.ip || '127.0.0.1');
    recordOwnLogin({ username, ip: req.ip, success: false });
    return res.status(401).json({ error:'The username or password was not recognized.' });
  }
  await regenerateSession(req);
  req.session.adminId = Number(admin.admin_id);
  req.session.adminUsername = admin.username;
  req.session.adminRole = admin.role || 'admin';
  req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  db.prepare("UPDATE admins SET last_login_utc=datetime('now') WHERE admin_id=?").run(admin.admin_id);
  audit(admin.admin_id, 'auth.login.success', admin.username, req.ip || '127.0.0.1');
  recordOwnLogin({ username: admin.username, ip: req.ip, success: true });
  try { await saveSession(req); clearFailedLogins(req.loginLimitKey); res.json({ ok:true }); }
  catch { res.status(500).json({ error:'Could not save sign-in session.' }); }
});

router.get('/me',requireAdmin,(req,res) => {
  const admin = db.prepare('SELECT admin_id, username, role, display_name, last_login_utc FROM admins WHERE admin_id=?').get(req.session.adminId);
  res.json({ admin_id: Number(admin.admin_id), username:admin.username, role:admin.role || 'admin', permissions:ROLE_PERMISSIONS[admin.role] || [], role_label:ROLE_LABELS[admin.role] || admin.role, display_name:admin.display_name || admin.username, last_login_utc: admin.last_login_utc || '', csrfToken:issueCsrf(req) });
});

router.post('/password', requireAdmin, checkCsrf, (req, res) => {
  const current = typeof req.body.current_password === 'string' ? req.body.current_password : '';
  const next = typeof req.body.new_password === 'string' ? req.body.new_password : '';
  if (!current || Buffer.byteLength(current, 'utf8') > 800) return res.status(422).json({ error: 'Enter your current password.' });
  const len = Array.from(next).length;
  if (len < 12 || len > 200 || Buffer.byteLength(next, 'utf8') > 800) return res.status(422).json({ error: 'New password must contain 12-200 characters.' });
  const row = db.prepare('SELECT admin_id, username, password_hash FROM admins WHERE admin_id=?').get(req.session.adminId);
  if (!row || !verifyPassword(current, row.password_hash)) return res.status(401).json({ error: 'Current password is incorrect.' });
  db.prepare('UPDATE admins SET password_hash=? WHERE admin_id=?').run(hashPassword(next), row.admin_id);
  revokeSessions(row.admin_id, req.sessionID);
  audit(row.admin_id, 'auth.password.change', row.username, 'Operator updated own password');
  res.json({ ok: true, message: 'Password updated.' });
});

router.post('/logout',requireAdmin,checkCsrf,(req,res,next) => {
  const actorId = req.session.adminId;
  const actorName = req.session.adminUsername;
  req.session.destroy((error) => {
    if (error) return next(error);
    audit(actorId, 'auth.logout', actorName, req.ip || '127.0.0.1');
    res.clearCookie('bluewatch.sid',{ path:'/' });
    res.json({ ok:true });
  });
});

module.exports = router;
