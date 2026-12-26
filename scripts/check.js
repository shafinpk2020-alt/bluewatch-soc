'use strict';
// Syntax-checks every JavaScript file in the project.
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const files = ['server', 'public/js', 'agent', 'scripts', 'tests'].flatMap((d) => fs.readdirSync(path.join(root, d), { recursive: true }).filter((f) => String(f).endsWith('.js')).map((f) => path.join(root, d, String(f))));
const failed = files.filter((f) => { const r = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' }); if (r.status) console.error(r.stderr); return r.status; });
console.log(`${files.length - failed.length}/${files.length} files passed the syntax check.`);
process.exitCode = failed.length ? 1 : 0;
