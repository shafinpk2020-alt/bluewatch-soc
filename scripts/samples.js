'use strict';
// Rebuilds samples/ from the demo generator, so the files always match what the parsers accept.
const fs = require('node:fs');
const path = require('node:path');
process.env.DB_FILE = ':memory:';
const { build } = require('../server/soc/demo');
const names = { linux_auth: 'linux_auth.log', windows_security: 'windows_security.xml', web_access: 'web_access.log', firewall: 'firewall_ufw.log', network: 'network_zeek_suricata.ndjson', authentication: 'authentication.ndjson', application: 'application.ndjson' };
const dir = path.resolve(__dirname, '..', 'samples');
fs.mkdirSync(dir, { recursive: true });
for (const [type, text] of Object.entries(build(Date.UTC(2026, 11, 20, 12)))) fs.writeFileSync(path.join(dir, names[type]), `${text}\n`);
console.log(`Wrote ${Object.keys(names).length} sample files to samples/.`);
