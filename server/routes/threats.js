'use strict';

const path = require('node:path');
const { spawn } = require('node:child_process');
const express = require('express');
const db = require('../db');
const config = require('../config');
const { requireAdmin, checkCsrf, denyViewer } = require('../middleware/auth');
const { displayBand } = require('../utils/classify');
const { threatPatterns } = require('../utils/metrics');
const { audit } = require('../utils/audit');

const router = express.Router();
router.use(requireAdmin);

function runCommand(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: config.root, windowsHide: true });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => { child.kill(); reject(new Error('Detection timed out after 20 seconds.')); }, 20000);
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', (error) => { clearTimeout(timer); reject(error); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code === 0) resolve(stdout.trim());
      else reject(new Error(stderr.trim() || 'Detection did not complete.'));
    });
  });
}

async function runAnalyzer() {
  const args = [path.join(config.root, 'analyzer.py'), '--db', config.databaseFile];
  const commands = process.platform === 'win32' ? ['py', 'python'] : ['python3', 'python'];
  let lastError = null;
  for (const command of commands) {
    try {
      return await runCommand(command, args);
    } catch (error) {
      lastError = error;
      if (error.code !== 'ENOENT') throw error;
    }
  }
  throw lastError || new Error('Python was not found. Run py analyzer.py from the project folder.');
}

router.get('/', (req, res) => {
  const patterns = threatPatterns(req.query.hours);
  const alerts = db.prepare(`SELECT alert_id, severity, username, source_ip, failure_count, status, first_seen_utc, last_seen_utc, created_at
    FROM alerts ORDER BY created_at DESC, alert_id DESC LIMIT 200`).all().map((row) => ({
    ...row,
    display_band: displayBand(row.severity, row.failure_count),
    origin: 'python_analyzer'
  }));
  res.json({ ...patterns, stored_alerts: alerts });
});

router.post('/scan', checkCsrf, denyViewer, async (req, res) => {
  try {
    const output = await runAnalyzer();
    audit(req.session.adminId, 'threat.scan', 'analyzer', output.slice(0, 180));
    res.json({ ok: true, message: output || 'Detection finished.', data_origin: 'python_analyzer' });
  } catch (error) {
    const message = error.code === 'ENOENT' ? 'Python was not found. Run py analyzer.py from the project folder.' : error.message;
    res.status(503).json({ error: message });
  }
});

module.exports = router;
