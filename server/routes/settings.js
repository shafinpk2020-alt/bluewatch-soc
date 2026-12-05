'use strict';

const express = require('express');
const db = require('../db');
const { requireAdmin, requireRole, checkCsrf } = require('../middleware/auth');
const { audit } = require('../utils/audit');
const router = express.Router();
router.use(requireAdmin);

router.get('/',(_req,res) => {
  const values = Object.fromEntries(db.prepare("SELECT setting_key,setting_value FROM system_settings WHERE setting_key IN ('failure_threshold','window_minutes','last_analyzer_run_utc')").all().map((row) => [row.setting_key,row.setting_value]));
  res.json({ settings:{ threshold:Number(values.failure_threshold||5),window_minutes:Number(values.window_minutes||10),last_analyzer_run_utc:values.last_analyzer_run_utc||'' } });
});
router.post('/', requireRole('admin'), checkCsrf, (req, res) => {
  const threshold = Number(req.body.threshold),windowMinutes = Number(req.body.window_minutes);
  if (!Number.isInteger(threshold)||threshold<3||threshold>100) return res.status(422).json({ error:'Failed attempts must be between 3 and 100.' });
  if (!Number.isInteger(windowMinutes)||windowMinutes<1||windowMinutes>120) return res.status(422).json({ error:'Time window must be between 1 and 120 minutes.' });
  const update = db.prepare("INSERT INTO system_settings (setting_key,setting_value,updated_by) VALUES (?,?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_by=excluded.updated_by,updated_at=datetime('now')");
  const save = db.transaction(() => { update.run('failure_threshold',String(threshold),req.session.adminId); update.run('window_minutes',String(windowMinutes),req.session.adminId); });
  save();
  audit(req.session.adminId, 'settings.rule', 'analyzer', `${threshold} failures / ${windowMinutes} minutes`);
  res.json({ ok:true,message:'Analyzer rule saved.' });
});

module.exports = router;
