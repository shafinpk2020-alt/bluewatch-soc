'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const config = require('./config');
const db = require('./db');
const { hashPassword,readInput } = require('./utils/security');
const { audit } = require('./utils/audit');

async function main() {
  if (db.prepare('SELECT COUNT(*) total FROM admins').get().total > 0) throw new Error('An admin already exists. Sign in at http://127.0.0.1:3000/login.html.');
  const username = (await readInput('Choose an admin username (3-32 letters, numbers, dot, dash, underscore): ',false)).trim();
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(username)) throw new Error('Username must be 3-32 characters using letters, numbers, dot, dash, or underscore.');
  const password = await readInput('Choose an admin password (12-200 characters; input is masked): ',true);
  const confirmation = await readInput('Re-enter the password (input is masked): ',true);
  const chars = Array.from(password).length;
  if (chars < 12 || chars > 200 || Buffer.byteLength(password,'utf8') > 800) throw new Error('Password must contain 12-200 characters.');
  if (password !== confirmation) throw new Error('The passwords did not match.');

  const envPath = path.join(config.root,'.env');
  let env = fs.existsSync(envPath) ? fs.readFileSync(envPath,'utf8') : '';
  let secret = process.env.SESSION_SECRET || '';
  if (secret.length < 32 || secret === 'generated-by-setup-admin') {
    secret = crypto.randomBytes(48).toString('hex');
    const lines = env.split(/\r?\n/).filter((line) => !/^\s*SESSION_SECRET\s*=/.test(line));
    lines.push(`SESSION_SECRET=${secret}`);
    fs.writeFileSync(envPath,`${lines.filter(Boolean).join('\n')}\n`,{ encoding:'utf8',mode:0o600 });
  }
  const created = db.prepare("INSERT INTO admins (username,password_hash,role,active) VALUES (?,?,'admin',1)").run(username,hashPassword(password));
  audit(Number(created.lastInsertRowid), 'admin.setup', username, 'Initial administrator created');
  console.log('Admin account created. Start BlueWatch with npm start, then open http://127.0.0.1:3000.');
}

main().catch((error) => { console.error(`Admin setup failed: ${error.message}`); process.exitCode=1; }).finally(() => db.close());
