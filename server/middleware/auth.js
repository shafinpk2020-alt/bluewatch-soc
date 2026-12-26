'use strict';

const crypto = require('node:crypto');
const db = require('../db');
const { can } = require('../soc/permissions');
const failedLogins = new Map();

function attachOperator(req) {
  if (req.operatorRole) return true;
  if (!req.session?.adminId) return false;
  const row = db.prepare('SELECT role, active FROM admins WHERE admin_id=?').get(req.session.adminId);
  if (!row || Number(row.active) === 0) return false;
  req.operatorRole = row.role || 'admin';
  return true;
}

function requireAdmin(req,res,next) {
  if (!attachOperator(req)) return res.status(401).json({ error: 'Your session ended. Sign in again.' });
  next();
}

function requireRole(...roles) {
  return (req,res,next) => {
    if (!attachOperator(req)) return res.status(401).json({ error: 'Your session ended. Sign in again.' });
    if (!roles.includes(req.operatorRole)) return res.status(403).json({ error: 'Your role cannot perform that action.' });
    next();
  };
}

function denyViewer(req,res,next) {
  if (!attachOperator(req)) return res.status(401).json({ error: 'Your session ended. Sign in again.' });
  if (req.operatorRole === 'viewer') return res.status(403).json({ error: 'Viewers can review monitoring data but cannot change it.' });
  next();
}
function requirePermission(permission) {
  return (req,res,next) => {
    if (!attachOperator(req)) return res.status(401).json({ error: 'Your session ended. Sign in again.' });
    if (!can(req.operatorRole, permission)) return res.status(403).json({ error: 'Your role cannot perform that action.' });
    next();
  };
}
function issueCsrf(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  return req.session.csrfToken;
}
function checkCsrf(req,res,next) {
  const supplied = req.get('X-CSRF-Token') || '';
  const saved = req.session?.csrfToken || '';
  if (!supplied || !saved || supplied.length !== saved.length || !crypto.timingSafeEqual(Buffer.from(supplied),Buffer.from(saved))) {
    return res.status(403).json({ error: 'Security token expired. Refresh the page and try again.' });
  }
  next();
}
function pruneFailedLogins(now) {
  for (const [k, v] of failedLogins.entries()) {
    if (v.resetAt <= now) failedLogins.delete(k);
  }
  while (failedLogins.size >= 5000) {
    const oldestKey = failedLogins.keys().next().value;
    if (oldestKey === undefined) break;
    failedLogins.delete(oldestKey);
  }
}
function loginLimit(req,res,next) {
  const key = req.ip;
  const now = Date.now();
  let record = failedLogins.get(key);
  if (!record || record.resetAt <= now) {
    if (failedLogins.size >= 1000) pruneFailedLogins(now);
    record = { attempts:0,resetAt:now+15*60*1000 };
    failedLogins.set(key,record);
  }
  if (record.attempts >= 5) return res.status(429).json({ error: 'Too many sign-in attempts. Wait 15 minutes and try again.' });
  req.loginLimitKey = key;
  next();
}
function recordFailedLogin(key) { const row=failedLogins.get(key); if (row) row.attempts += 1; }
function clearFailedLogins(key) { failedLogins.delete(key); }
function regenerateSession(req) { return new Promise((resolve,reject) => req.session.regenerate((error) => error ? reject(error) : resolve())); }
function saveSession(req) { return new Promise((resolve,reject) => req.session.save((error) => error ? reject(error) : resolve())); }

module.exports = { requireAdmin,requireRole,requirePermission,denyViewer,issueCsrf,checkCsrf,loginLimit,recordFailedLogin,clearFailedLogins,regenerateSession,saveSession };
