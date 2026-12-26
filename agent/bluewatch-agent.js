#!/usr/bin/env node
'use strict';
/*
 * BlueWatch endpoint agent. Read-only: it sends a heartbeat and new log lines to BlueWatch and changes nothing on the host.
 *   BLUEWATCH_URL=http://127.0.0.1:3000  BLUEWATCH_KEY=bw_...   node agent/bluewatch-agent.js [options]
 *   --tail <source_type>=<file>   follow a log file (repeatable), for example linux_auth=/var/log/auth.log
 *   --windows-security            follow the Windows Security log (needs an elevated prompt)
 *   --once                        send one heartbeat and exit
 */
const fs = require('node:fs');
const os = require('node:os');
const { execFile } = require('node:child_process');

const VERSION = '1.0.0';
const base = (process.env.BLUEWATCH_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
const key = process.env.BLUEWATCH_KEY || '';
const args = process.argv.slice(2);
const tails = args.flatMap((a, i) => (a === '--tail' ? [args[i + 1] || ''] : [])).map((t) => { const at = t.indexOf('='); return { type: t.slice(0, at), file: t.slice(at + 1), position: null, rest: '' }; });
if (!key) { console.error('Set BLUEWATCH_KEY to an ingestion key from System Administration > Ingestion keys.'); process.exit(1); }
if (tails.some((t) => !t.type || !t.file)) { console.error('Use --tail source_type=path'); process.exit(1); }
if (base.startsWith('http://') && !/^http:\/\/(127\.|localhost|\[::1\])/.test(base)) console.warn('Warning: the ingestion key and logs are being sent without TLS.');

const log = (...m) => console.log(new Date().toISOString(), ...m);
async function post(path, body, type) {
  const response = await fetch(`${base}${path}`, { method: 'POST', headers: { 'X-API-Key': key, 'Content-Type': type }, body, signal: AbortSignal.timeout(15000) });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) { const error = new Error(data.error || `HTTP ${response.status}`); error.permanent = response.status === 422; throw error; }
  return data;
}
const address = () => Object.values(os.networkInterfaces()).flat().find((i) => i && i.family === 'IPv4' && !i.internal)?.address || '127.0.0.1';
let lastCpu = null;
function cpu() {
  const now = os.cpus().reduce((n, c) => { const total = Object.values(c.times).reduce((a, b) => a + b, 0); return [n[0] + total - c.times.idle, n[1] + total]; }, [0, 0]);
  const value = lastCpu && now[1] > lastCpu[1] ? ((now[0] - lastCpu[0]) / (now[1] - lastCpu[1])) * 100 : undefined;
  lastCpu = now;
  return value;
}
function heartbeat() {
  let disk; try { const s = fs.statfsSync(os.platform() === 'win32' ? 'C:\\' : '/'); disk = (1 - s.bavail / s.blocks) * 100; } catch { /* not available */ }
  return post('/api/ingest/heartbeat', JSON.stringify({ hostname: os.hostname(), os: `${os.version()} (${os.release()})`, ip_address: address(), agent_version: VERSION, metrics: { uptime_seconds: os.uptime(), memory_used_percent: (1 - os.freemem() / os.totalmem()) * 100, load_percent: cpu(), disk_used_percent: disk } }), 'application/json');
}
async function readTail(t) {
  const { size } = fs.statSync(t.file);
  if (t.position === null) { t.position = size; return; } // start at the end: history is uploaded separately
  if (size < t.position) { t.position = 0; t.rest = ''; } // rotated or truncated
  if (size === t.position) return;
  const length = Math.min(size - t.position, 1_000_000), buffer = Buffer.alloc(length), fd = fs.openSync(t.file, 'r');
  try { fs.readSync(fd, buffer, 0, length, t.position); } finally { fs.closeSync(fd); }
  const end = buffer.lastIndexOf(10) + 1; // whole lines only, which also avoids splitting a UTF-8 character
  if (!end) return;
  try {
    const r = await post(`/api/ingest/${t.type}?hostname=${encodeURIComponent(os.hostname())}&offset_minutes=${-new Date().getTimezoneOffset()}`, buffer.subarray(0, end).toString('utf8'), 'text/plain');
    log(`${t.file}: ${r.accepted} sent, ${r.rejected} rejected`);
  } catch (error) { if (!error.permanent) throw error; log(`${t.file}: ${error.message}`); }
  t.position += end; // advanced only after the server has answered, so an outage loses nothing
}
let since = new Date();
function readWindows() {
  const script = `$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; try { Get-WinEvent -FilterHashtable @{LogName='Security';StartTime=[datetime]::Parse('${since.toISOString()}');Id=4624,4625,4648,4688,4697,4698,4720,4726,4728,4732,4740,4756,1102} -MaxEvents 500 | ForEach-Object { $_.ToXml() } } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }`;
  const started = new Date();
  return new Promise((resolve, reject) => execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, maxBuffer: 20_000_000, timeout: 60000 }, (error, stdout) => (error ? reject(new Error('Windows Security log could not be read. Run the agent from an elevated prompt.')) : resolve(stdout)))).then(async (xml) => {
    if (xml.trim()) { const r = await post('/api/ingest/windows_security', xml, 'application/xml'); log(`Windows Security: ${r.accepted} sent, ${r.duplicates} already stored`); }
    since = new Date(started.getTime() - 5000); // small overlap; the server drops duplicates
  });
}
function every(seconds, name, work) {
  let busy = false;
  const tick = async () => { if (busy) return; busy = true; try { await work(); } catch (error) { log(`${name}: ${error.message}`); } finally { busy = false; } };
  tick(); setInterval(tick, seconds * 1000);
}
(async () => {
  if (args.includes('--once')) { try { await heartbeat(); log('Heartbeat accepted.'); } catch (error) { console.error(error.message); process.exitCode = 1; } return; }
  log(`BlueWatch agent ${VERSION} on ${os.hostname()} -> ${base}`);
  every(60, 'heartbeat', heartbeat);
  for (const t of tails) every(5, t.file, () => readTail(t));
  if (args.includes('--windows-security')) every(30, 'windows', readWindows);
})();
