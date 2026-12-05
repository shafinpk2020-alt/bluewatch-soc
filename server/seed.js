'use strict';

const db = require('./db');

const insert = db.prepare(`INSERT INTO login_events (username,source_ip,outcome,event_source,event_time)
  VALUES (?,?,?,'sample_data',datetime('now',?))`);
const count = db.prepare('SELECT COUNT(*) total FROM login_events').get().total;
if (count === 0) {
  const add = db.transaction((rows) => rows.forEach(([username,ip,outcome,offset]) => insert.run(username,ip,outcome,offset)));
  add([
    ['alice','192.0.2.10','failure','-9 minutes'],['alice','192.0.2.10','failure','-8 minutes'],['alice','192.0.2.10','failure','-7 minutes'],['alice','192.0.2.10','failure','-6 minutes'],['alice','192.0.2.10','failure','-5 minutes'],
    ['bob','198.51.100.23','failure','-10 minutes'],['bob','198.51.100.23','failure','-9 minutes'],['bob','198.51.100.23','failure','-8 minutes'],['bob','198.51.100.23','failure','-7 minutes'],['bob','198.51.100.23','failure','-6 minutes'],['bob','198.51.100.23','failure','-5 minutes'],['bob','198.51.100.23','failure','-4 minutes'],['bob','198.51.100.23','failure','-3 minutes'],['bob','198.51.100.23','failure','-2 minutes'],['bob','198.51.100.23','failure','-1 minute'],['bob','198.51.100.23','failure','-1 minute'],['bob','198.51.100.23','failure','-1 minute'],['bob','198.51.100.23','failure','-1 minute'],['bob','198.51.100.23','failure','-1 minute'],['bob','198.51.100.23','failure','-1 minute'],
    ['charlie','203.0.113.42','success','-32 minutes'],['charlie','203.0.113.42','failure','-28 minutes'],['demo-user','192.0.2.44','failure','-2 hours']
  ]);
  console.log('Added fictional sample login events.');
} else {
  console.log('The database already has login events; sample records were left unchanged.');
}
console.log(`SQLite database ready at ${require('./config').databaseFile}`);
