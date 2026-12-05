
'use strict';

const db = require('./server/db');
const { hashPassword, readInput } = require('./server/utils/security');
const { audit } = require('./server/utils/audit');

async function main() {
  const targetUser = (process.argv[2] || 'admin').trim();
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(targetUser)) {
    throw new Error('Username must be 3-32 characters using letters, numbers, dot, dash, or underscore.');
  }

  const admin = db.prepare('SELECT admin_id, username FROM admins WHERE username = ?').get(targetUser);
  if (!admin) {
    throw new Error(`Operator account "${targetUser}" was not found.`);
  }

  const password = await readInput(`Enter new password for ${admin.username} (12-200 characters): `, true);
  const confirm = await readInput('Confirm new password: ', true);

  const chars = Array.from(password).length;
  if (chars < 12 || chars > 200 || Buffer.byteLength(password, 'utf8') > 800) {
    throw new Error('Password must contain 12-200 characters.');
  }
  if (password !== confirm) {
    throw new Error('Passwords do not match.');
  }

  db.prepare('UPDATE admins SET password_hash = ? WHERE admin_id = ?').run(hashPassword(password), admin.admin_id);
  audit(admin.admin_id, 'auth.password.cli_reset', admin.username, 'Password reset via CLI');

  console.log(`\nPassword reset successfully for ${admin.username}!`);
}

main()
  .catch((error) => {
    console.error('\nReset failed:', error.message);
    process.exitCode = 1;
  })
  .finally(() => db.close());
