'use strict';

const db = require('../db');
const bus = require('./bus');
const { can } = require('./permissions');

/** In-app notifications. target: an admin_id, or a permission name to reach everyone who holds it. */
function notify({ target, severity = 'info', title, body = null, link = null }) {
  const ids = typeof target === 'number' ? [target] : db.prepare('SELECT admin_id, role FROM admins WHERE active=1').all().filter((a) => can(a.role, target)).map((a) => a.admin_id);
  const add = db.prepare('INSERT INTO notifications (admin_id,severity,title,body,link) VALUES (?,?,?,?,?)');
  for (const id of ids) add.run(id, severity, title.slice(0, 200), body, link);
  if (ids.length) bus.emit('notification', { admin_ids: ids, severity, title, link });
  return ids.length;
}
module.exports = { notify };
