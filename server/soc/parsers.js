'use strict';

const net = require('node:net');

// Turns raw vendor formats into one normalized event shape. Every parser is pure so it can be unit tested.
const SOURCE_TYPES = {
  windows_security: 'Windows security event export (XML, JSON or CSV)',
  linux_auth: 'Linux auth.log / secure (syslog)',
  web_access: 'Web server access log (Apache / Nginx combined)',
  firewall: 'Firewall log (iptables / UFW, Windows Firewall, CSV)',
  application: 'Application log (JSON lines or text)',
  authentication: 'Authentication events (JSON or CSV)',
  network: 'Network security events (Suricata EVE, Zeek conn JSON, JSON)'
};
const CATEGORIES = ['authentication', 'privilege', 'process', 'file', 'network', 'web', 'malware', 'account', 'system', 'application'];
const OUTCOMES = ['success', 'failure', 'denied', 'allowed', 'unknown'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
const MAX_LINE = 16000;

const cut = (value, max) => (value === undefined || value === null || value === '' || value === '-' ? null : String(value).replace(/\u0000/g, '').slice(0, max));
const ipOf = (value) => {
  const clean = String(value ?? '').trim().replace(/^::ffff:/i, '').replace(/^\[|\]$/g, '');
  return net.isIP(clean) ? clean.toLowerCase() : null;
};
const portOf = (value) => { const n = Number(value); return Number.isInteger(n) && n > 0 && n <= 65535 ? n : null; };
const intOf = (value) => { const n = Number(value); return value !== null && value !== '' && Number.isFinite(n) && n >= 0 ? Math.floor(n) : null; };
const baseName = (value) => (value ? String(value).split(/[\\/]/).pop() : null);

/** Converts any supported timestamp to UTC "YYYY-MM-DD HH:MM:SS". Zone-less input uses offsetMinutes (east of UTC). */
function toUtc(value, { offsetMinutes = 0, now = Date.now() } = {}) {
  if (value === undefined || value === null || value === '') return null;
  let ms = NaN;
  const naive = (y, mo, d, h, mi, s) => {
    const stamp = Date.UTC(y, mo, d, h, mi, s);
    const check = new Date(stamp);
    return check.getUTCMonth() === mo && check.getUTCDate() === d ? stamp - offsetMinutes * 60000 : NaN;
  };
  const text = String(value).trim();
  let m;
  if (/^\d{9,10}(\.\d+)?$/.test(text)) ms = Number(text) * 1000;
  else if (/^\d{13}$/.test(text)) ms = Number(text);
  else if ((m = text.match(/^\/Date\((\d+)/))) ms = Number(m[1]);
  else if ((m = text.match(/^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?\s*(Z|[+-]\d\d:?\d\d)?$/))) {
    ms = naive(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    if (m[7]) {
      ms += offsetMinutes * 60000;
      if (m[7] !== 'Z') { const o = m[7].replace(':', ''); ms -= (o[0] === '-' ? -1 : 1) * (Number(o.slice(1, 3)) * 60 + Number(o.slice(3, 5))) * 60000; }
    }
  } else if ((m = text.match(/^(\d\d)\/([A-Za-z]{3})\/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)$/))) {
    ms = Date.UTC(+m[3], MONTHS[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6]) - (m[7] === '-' ? -1 : 1) * (+m[8] * 60 + +m[9]) * 60000;
  } else if ((m = text.match(/^([A-Za-z]{3})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d)$/)) && MONTHS[m[1].toLowerCase()] !== undefined) {
    // Classic syslog has no year: use this year, or last year if that would be in the future.
    const year = new Date(now).getUTCFullYear();
    ms = naive(year, MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]);
    if (!(ms <= now + 86400000)) ms = naive(year - 1, MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]);
  } else if ((m = text.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4}),? (\d{1,2}):(\d\d):(\d\d)\s*(AM|PM)?$/i))) {
    let hour = +m[4];
    if (m[7]) hour = (hour % 12) + (m[7].toUpperCase() === 'PM' ? 12 : 0);
    ms = naive(+m[3], m[1] - 1, +m[2], hour, +m[5], +m[6]);
  }
  if (!Number.isFinite(ms) || ms < Date.UTC(2000, 0, 1) || ms > now + 86400000) return null;
  return new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
}

function parseCsv(content) {
  const rows = [];
  let row = [], cell = '', quoted = false;
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i];
    if (quoted) {
      if (ch === '"') { if (content[i + 1] === '"') { cell += '"'; i += 1; } else quoted = false; } else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\n') { row.push(cell.replace(/\r$/, '')); rows.push(row); row = []; cell = ''; }
    else cell += ch;
  }
  if (cell || row.length) { row.push(cell.replace(/\r$/, '')); rows.push(row); }
  const [header, ...body] = rows.filter((r) => r.some((c) => c.trim()));
  if (!header) return [];
  const keys = header.map((h) => h.replace(/^\uFEFF/, '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '_'));
  return body.map((r) => Object.fromEntries(keys.map((k, i) => [k, r[i] ?? ''])));
}

/* ---------- Windows ---------- */
const WIN = {
  4624: ['authentication', 'login', 'success', 'info'], 4625: ['authentication', 'login', 'failure', 'low'],
  4634: ['authentication', 'logoff', 'success', 'info'], 4648: ['authentication', 'explicit_credentials', 'success', 'low'],
  4672: ['privilege', 'special_privileges_assigned', 'success', 'info'], 4688: ['process', 'process_start', 'success', 'info'],
  4697: ['system', 'service_installed', 'success', 'medium'], 7045: ['system', 'service_installed', 'success', 'medium'],
  4698: ['system', 'scheduled_task_created', 'success', 'medium'], 4720: ['account', 'account_created', 'success', 'medium'],
  4726: ['account', 'account_deleted', 'success', 'medium'], 4728: ['privilege', 'group_member_added', 'success', 'medium'],
  4732: ['privilege', 'group_member_added', 'success', 'medium'], 4756: ['privilege', 'group_member_added', 'success', 'medium'],
  4740: ['account', 'account_locked', 'failure', 'medium'], 1102: ['system', 'audit_log_cleared', 'success', 'high'],
  4663: ['file', 'file_accessed', 'success', 'info'], 4656: ['file', 'file_access_denied', 'denied', 'low'],
  5156: ['network', 'connection', 'allowed', 'info'], 5157: ['network', 'connection', 'denied', 'low'],
  1116: ['malware', 'malware_detected', 'unknown', 'high'], 1117: ['malware', 'malware_remediated', 'success', 'high'],
  5001: ['system', 'protection_disabled', 'success', 'high']
};
const xmlText = (value) => String(value ?? '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Math.min(Number(n), 0x10ffff))).replace(/&amp;/g, '&');

function windowsXml(xml) {
  const data = {};
  for (const m of xml.matchAll(/<Data Name=['"]([^'"]{1,64})['"]\s*(?:\/>|>([^<]*)<\/Data>)/g)) data[m[1]] = xmlText(m[2]);
  return {
    EventID: xml.match(/<EventID[^>]*>(\d+)</)?.[1],
    TimeCreated: xml.match(/<TimeCreated SystemTime=['"]([^'"]+)['"]/)?.[1],
    Computer: xmlText(xml.match(/<Computer>([^<]*)</)?.[1]),
    EventData: data
  };
}
function messageFields(message) {
  const text = String(message || '');
  const all = (label) => [...text.matchAll(new RegExp(`${label}:[ \\t]*([^\\r\\n]*)`, 'g'))].map((m) => m[1].trim()).filter((v) => v && v !== '-');
  const accounts = all('Account Name');
  return {
    TargetUserName: accounts.at(-1), SubjectUserName: accounts[0], IpAddress: all('Source Network Address')[0], IpPort: all('Source Port')[0],
    NewProcessName: all('New Process Name')[0], CommandLine: all('Process Command Line')[0], ParentProcessName: all('Creator Process Name')[0],
    ObjectName: all('Object Name')[0], ServiceName: all('Service Name')[0], TaskName: all('Task Name')[0], GroupName: all('Group Name')[0]
  };
}
function windowsRecord(input, opts) {
  const code = Number(input.EventID ?? input.EventId ?? input.Id ?? input.event_id ?? input.event_code);
  if (!Number.isInteger(code)) return { error: 'No Windows event ID was found.' };
  const time = toUtc(input.TimeCreated?.SystemTime ?? input.TimeCreated ?? input.timestamp ?? input.date_and_time ?? input.time_created, opts);
  if (!time) return { error: 'The event timestamp is missing or not recognized.' };
  const message = input.Message ?? input.message ?? input.description ?? '';
  const flat = { ...messageFields(message), ...(input.EventData && typeof input.EventData === 'object' ? input.EventData : {}) };
  const f = (...names) => { for (const n of names) { const v = flat[n] ?? input[n]; if (v !== undefined && v !== null && v !== '' && v !== '-') return v; } return null; };
  const [category, action, outcome, severity] = WIN[code] || ['system', 'windows_event', 'unknown', 'info'];
  const isGroup = action === 'group_member_added';
  const user = category === 'process' || isGroup || ['service_installed', 'scheduled_task_created', 'audit_log_cleared'].includes(action) ? f('SubjectUserName', 'TargetUserName', 'username') : f('TargetUserName', 'SubjectUserName', 'username');
  const proc = f('NewProcessName', 'ProcessName', 'process_name');
  const summary = {
    group_member_added: () => `Member ${f('MemberName', 'MemberSid') || 'account'} added to group ${f('TargetUserName', 'GroupName') || 'unknown'}`,
    service_installed: () => `Service installed: ${f('ServiceName') || 'unknown'} ${f('ImagePath', 'ServiceFileName') || ''}`,
    scheduled_task_created: () => `Scheduled task created: ${f('TaskName') || 'unknown'}`,
    malware_detected: () => `Antimalware detection: ${f('Threat Name', 'ThreatName') || 'unnamed'}`
  }[action];
  return {
    event_time: time, category, action, outcome, severity, event_code: String(code),
    username: user, hostname: input.Computer || input.MachineName || input.computer || input.hostname,
    src_ip: ipOf(f('IpAddress', 'SourceAddress', 'src_ip')), src_port: portOf(f('IpPort', 'SourcePort')),
    dst_ip: ipOf(f('DestAddress', 'dst_ip')), dst_port: portOf(f('DestPort', 'dst_port')),
    process_name: baseName(proc), command_line: f('CommandLine', 'command_line') || (action === 'service_installed' ? f('ImagePath', 'ServiceFileName') : null),
    parent_process: baseName(f('ParentProcessName', 'parent_process')), file_path: f('ObjectName', 'Path', 'file_path'), file_hash: f('SHA256', 'file_hash'),
    message: summary ? summary() : (String(message).split(/\r?\n/)[0] || `Windows event ${code} (${action.replaceAll('_', ' ')})`)
  };
}

/* ---------- Syslog / Linux ---------- */
function syslogHeader(line, opts) {
  const m = line.match(/^(?:<\d{1,3}>)?([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S*) (\S+) ([^\s:[\]]+)(?:\[(\d+)\])?: ?(.*)$/);
  if (!m) return null;
  return { time: toUtc(m[1], opts), host: m[2], program: m[3], message: m[5] };
}
function linuxRecord(line, opts) {
  const h = syslogHeader(line, opts);
  if (!h) return { error: 'Line is not in syslog format.' };
  if (!h.time) return { error: 'The syslog timestamp is not valid.' };
  const base = { event_time: h.time, hostname: h.host, process_name: h.program, message: h.message, category: 'system', action: 'syslog', outcome: 'unknown', severity: 'info' };
  const msg = h.message;
  let m;
  if (/^sshd/.test(h.program)) {
    if ((m = msg.match(/^Failed (\S+) for (?:invalid user )?(\S*) from (\S+) port (\d+)/))) return { ...base, category: 'authentication', action: 'login', outcome: 'failure', severity: 'low', username: m[2], src_ip: ipOf(m[3]), src_port: portOf(m[4]), protocol: 'ssh', event_code: /invalid user/.test(msg) ? 'ssh_invalid_user' : 'ssh_failed' };
    if ((m = msg.match(/^Accepted (\S+) for (\S+) from (\S+) port (\d+)/))) return { ...base, category: 'authentication', action: 'login', outcome: 'success', username: m[2], src_ip: ipOf(m[3]), src_port: portOf(m[4]), protocol: 'ssh', event_code: 'ssh_accepted' };
    // "Invalid user" precedes the matching "Failed password" line, so it is kept as context and not counted as a second failure.
    if ((m = msg.match(/^Invalid user (\S*) from (\S+)/))) return { ...base, category: 'authentication', action: 'invalid_user', severity: 'low', username: m[1], src_ip: ipOf(m[2]), protocol: 'ssh' };
  }
  if (h.program === 'sudo') {
    m = msg.match(/^\s*(\S+) : (.*)$/);
    const command = msg.match(/COMMAND=(.*)$/)?.[1];
    const target = msg.match(/USER=(\S+)/)?.[1];
    if (m && /NOT in sudoers/.test(msg)) return { ...base, category: 'privilege', action: 'sudo_denied', outcome: 'denied', severity: 'high', username: m[1], command_line: command };
    if (m && /incorrect password attempt/.test(msg)) return { ...base, category: 'privilege', action: 'sudo_failed', outcome: 'failure', severity: 'medium', username: m[1], command_line: command };
    if (m && command) return { ...base, category: 'privilege', action: 'sudo_command', outcome: 'success', username: m[1], command_line: command, message: `sudo to ${target || 'root'}: ${command}` };
  }
  if (h.program === 'su' && (m = msg.match(/FAILED SU \(to (\S+)\) (\S+)/i))) return { ...base, category: 'privilege', action: 'su_failed', outcome: 'failure', severity: 'medium', username: m[2] };
  if (h.program === 'useradd' && (m = msg.match(/new user: name=([^,\s]+), UID=(\d+)/))) return { ...base, category: 'account', action: 'account_created', outcome: 'success', severity: m[2] === '0' ? 'critical' : 'medium', username: m[1], event_code: `uid_${m[2]}` };
  if (['usermod', 'gpasswd'].includes(h.program) && (m = msg.match(/(?:add '([^']+)' to (?:shadow )?group '([^']+)'|user (\S+) added by \S+ to group (\S+))/))) return { ...base, category: 'privilege', action: 'group_member_added', outcome: 'success', severity: 'medium', username: m[1] || m[3], message: `${m[1] || m[3]} added to group ${m[2] || m[4]}` };
  if (h.program === 'clamd' && (m = msg.match(/^(.+?): (\S+) FOUND$/))) return { ...base, category: 'malware', action: 'malware_detected', severity: 'high', file_path: m[1], message: `Antimalware detection: ${m[2]} in ${m[1]}` };
  if ((m = msg.match(/authentication failure;.*rhost=(\S*)(?:\s+user=(\S+))?/))) return { ...base, category: 'authentication', action: 'pam_failure', outcome: 'unknown', username: m[2], src_ip: ipOf(m[1]) };
  if (h.program === 'audit' || h.program === 'auditd' || h.program === 'aide') {
    const path = msg.match(/(?:name=|changed: |path=)"?([^"\s]+)"?/)?.[1];
    const user = msg.match(/(?:auid|user)="?([^"\s]+)"?/)?.[1];
    const exe = msg.match(/exe="?([^"\s]+)"?/)?.[1];
    const cmd = msg.match(/(?:cmd|proctitle)="([^"]+)"/)?.[1];
    if (cmd) return { ...base, category: 'process', action: 'process_start', outcome: 'success', username: user, process_name: baseName(exe || cmd.split(' ')[0]), command_line: cmd };
    if (path) return { ...base, category: 'file', action: 'file_modified', outcome: 'success', severity: 'low', username: user, process_name: baseName(exe) || h.program, file_path: path };
  }
  return base;
}

/* ---------- Web ---------- */
function webRecord(line, opts) {
  const m = line.match(/^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/);
  if (!m) return { error: 'Line is not in combined access-log format.' };
  const time = toUtc(m[3], opts);
  if (!time) return { error: 'The access-log timestamp is not valid.' };
  const [method, url] = m[4].split(' ');
  const status = Number(m[5]);
  return {
    event_time: time, category: 'web', action: 'http_request', src_ip: ipOf(m[1]), username: m[2] === '-' ? null : m[2],
    http_method: method, url: url || m[4], http_status: status, bytes_out: intOf(m[6]), user_agent: m[8], protocol: 'http',
    outcome: status === 401 || status === 403 ? 'denied' : status >= 400 ? 'failure' : 'success', severity: status === 401 || status === 403 ? 'low' : 'info',
    hostname: opts.hostname, message: `${m[4].slice(0, 300)} -> ${status}`
  };
}

/* ---------- Firewall ---------- */
function firewallRecord(line, opts) {
  let m;
  if ((m = line.match(/^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) (ALLOW|DROP) (\S+) (\S+) (\S+) (\S+) (\S+)/))) {
    const time = toUtc(`${m[1]} ${m[2]}`, opts);
    if (!time) return { error: 'The firewall timestamp is not valid.' };
    return { event_time: time, category: 'network', action: 'connection', outcome: m[3] === 'ALLOW' ? 'allowed' : 'denied', severity: m[3] === 'ALLOW' ? 'info' : 'low', protocol: m[4].toLowerCase(), src_ip: ipOf(m[5]), dst_ip: ipOf(m[6]), src_port: portOf(m[7]), dst_port: portOf(m[8]), hostname: opts.hostname, message: `${m[3]} ${m[4]} ${m[5]}:${m[7]} -> ${m[6]}:${m[8]}` };
  }
  const h = syslogHeader(line, opts);
  if (!h || !/\bSRC=/.test(h.message)) return { error: 'Line is not a supported firewall record.' };
  if (!h.time) return { error: 'The firewall timestamp is not valid.' };
  const kv = Object.fromEntries([...h.message.matchAll(/\b([A-Z]+)=(\S*)/g)].map((x) => [x[1], x[2]]));
  const denied = /BLOCK|DROP|DENY|REJECT/i.test(h.message.split('SRC=')[0]);
  return { event_time: h.time, hostname: h.host, category: 'network', action: 'connection', outcome: denied ? 'denied' : 'allowed', severity: denied ? 'low' : 'info', src_ip: ipOf(kv.SRC), dst_ip: ipOf(kv.DST), src_port: portOf(kv.SPT), dst_port: portOf(kv.DPT), protocol: (kv.PROTO || '').toLowerCase(), bytes_out: intOf(kv.LEN ?? null), message: `${denied ? 'Blocked' : 'Allowed'} ${kv.PROTO || ''} ${kv.SRC}:${kv.SPT || '-'} -> ${kv.DST}:${kv.DPT || '-'}` };
}

/* ---------- JSON / generic ---------- */
function networkRecord(input, opts) {
  if (input.event_type && input.src_ip) { // Suricata EVE
    const time = toUtc(input.timestamp, opts);
    if (!time) return { error: 'The event timestamp is missing or not recognized.' };
    const alert = input.alert;
    return {
      event_time: time, category: 'network', action: alert ? 'ids_alert' : 'connection', outcome: alert?.action === 'blocked' ? 'denied' : 'allowed',
      severity: alert ? ({ 1: 'high', 2: 'medium' })[alert.severity] || 'low' : 'info', src_ip: ipOf(input.src_ip), dst_ip: ipOf(input.dest_ip), src_port: portOf(input.src_port), dst_port: portOf(input.dest_port),
      protocol: String(input.app_proto || input.proto || '').toLowerCase(), hostname: input.host, domain: input.dns?.rrname || input.tls?.sni || input.http?.hostname, bytes_out: intOf(input.flow?.bytes_toserver ?? null),
      event_code: alert ? String(alert.signature_id ?? '') : null, message: alert ? `IDS: ${alert.signature}` : `${input.event_type} ${input.src_ip} -> ${input.dest_ip}`
    };
  }
  if (input['id.orig_h']) { // Zeek conn.log
    const time = toUtc(input.ts, opts);
    if (!time) return { error: 'The event timestamp is missing or not recognized.' };
    const denied = ['S0', 'REJ'].includes(input.conn_state);
    return { event_time: time, category: 'network', action: 'connection', outcome: denied ? 'denied' : 'allowed', severity: 'info', src_ip: ipOf(input['id.orig_h']), src_port: portOf(input['id.orig_p']), dst_ip: ipOf(input['id.resp_h']), dst_port: portOf(input['id.resp_p']), protocol: input.service || input.proto, bytes_out: intOf(input.orig_bytes ?? null), hostname: input.host, message: `${input.proto} ${input['id.orig_h']} -> ${input['id.resp_h']}:${input['id.resp_p']} ${input.conn_state || ''}` };
  }
  return genericRecord(input, opts, { category: 'network', action: 'connection' });
}
function genericRecord(input, opts, defaults) {
  const pick = (...names) => { for (const n of names) if (input[n] !== undefined && input[n] !== null && input[n] !== '') return input[n]; return null; };
  const time = toUtc(pick('event_time', 'timestamp', '@timestamp', 'time', 'ts', 'date'), opts);
  if (!time) return { error: 'The event timestamp is missing or not recognized.' };
  const word = (v) => String(v ?? '').toLowerCase();
  // Many firewalls put the verdict in "action" and have no outcome field.
  const action = pick('action', 'event', 'event_type');
  const isVerdict = /^(den(y|ied)|block(ed)?|drop(ped)?|reject(ed)?|allow(ed)?|accept(ed)?)$/.test(word(action));
  const rawOutcome = word(pick('outcome', 'result', 'status') || (isVerdict ? action : ''));
  const outcome = OUTCOMES.includes(rawOutcome) ? rawOutcome : /fail|invalid|error/.test(rawOutcome) ? 'failure' : /succ|ok/.test(rawOutcome) ? 'success' : /den|block|drop|reject/.test(rawOutcome) ? 'denied' : /allow|accept/.test(rawOutcome) ? 'allowed' : 'unknown';
  const level = word(pick('severity', 'level'));
  const severity = SEVERITIES.includes(level) ? level : ({ fatal: 'high', error: 'medium', err: 'medium', warn: 'low', warning: 'low' })[level] || (outcome === 'failure' || outcome === 'denied' ? 'low' : 'info');
  const category = word(pick('category'));
  return {
    event_time: time, category: CATEGORIES.includes(category) ? category : defaults.category, action: (!isVerdict && action) || defaults.action, outcome, severity,
    src_ip: ipOf(pick('src_ip', 'source_ip', 'client_ip', 'ip', 'remote_addr')), src_port: portOf(pick('src_port', 'source_port')), dst_ip: ipOf(pick('dst_ip', 'dest_ip', 'destination_ip')), dst_port: portOf(pick('dst_port', 'dest_port', 'destination_port')),
    protocol: pick('protocol', 'proto'), username: pick('username', 'user', 'account'), hostname: pick('hostname', 'host', 'computer') || opts.hostname, process_name: pick('process_name', 'process'), command_line: pick('command_line', 'cmdline'), parent_process: pick('parent_process'),
    file_path: pick('file_path', 'path'), file_hash: pick('file_hash', 'sha256', 'md5'), domain: pick('domain', 'query'), url: pick('url', 'uri'), http_method: pick('http_method', 'method'), http_status: intOf(pick('http_status', 'status_code')), user_agent: pick('user_agent'),
    bytes_out: intOf(pick('bytes_out', 'bytes_sent', 'bytes')), country: /^[A-Za-z]{2}$/.test(pick('country', 'country_code') || '') ? pick('country', 'country_code').toUpperCase() : null, event_code: pick('event_code', 'code'), message: pick('message', 'msg') || `${defaults.category} event`
  };
}
function applicationLine(line, opts) {
  const m = line.match(/^(\S+ ?\d\d:\d\d:\d\d\S*|\S+T\S+)\s+\[?(FATAL|ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\]?\s+(?:\[?([\w.-]{1,64})\]?:?\s+)?(.*)$/i);
  if (!m) return { error: 'Line is not in "timestamp LEVEL component message" format.' };
  const record = genericRecord({ timestamp: m[1], level: m[2], message: m[4] }, opts, { category: 'application', action: 'app_log' });
  if (!record.error) { record.process_name = m[3]; record.src_ip = ipOf(m[4].match(/\b(?:ip|client|from)[=: ]+([0-9a-f.:]{3,45})/i)?.[1]); record.username = m[4].match(/\buser[=: ]+"?([\w.@-]{1,64})/i)?.[1] || null; }
  return record;
}

const STRUCTURED = { windows_security: windowsRecord, authentication: (r, o) => genericRecord(r, o, { category: 'authentication', action: 'login' }), application: (r, o) => genericRecord(r, o, { category: 'application', action: 'app_log' }), network: networkRecord, firewall: (r, o) => genericRecord(r, o, { category: 'network', action: 'connection' }), web_access: (r, o) => genericRecord(r, o, { category: 'web', action: 'http_request' }), linux_auth: (r, o) => genericRecord(r, o, { category: 'authentication', action: 'login' }) };
const LINES = { linux_auth: linuxRecord, web_access: webRecord, firewall: firewallRecord, application: applicationLine };

const LIMITS = { action: 64, username: 128, hostname: 128, process_name: 128, command_line: 2000, parent_process: 128, file_path: 512, file_hash: 128, domain: 253, url: 2000, http_method: 16, user_agent: 400, protocol: 24, event_code: 64, message: 1000 };
const FIELDS = ['event_time', 'category', 'action', 'outcome', 'severity', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'username', 'hostname', 'process_name', 'command_line', 'parent_process', 'file_path', 'file_hash', 'domain', 'url', 'http_method', 'http_status', 'user_agent', 'bytes_out', 'country', 'event_code', 'message'];
function finish(record) {
  const out = {};
  for (const field of FIELDS) out[field] = LIMITS[field] ? cut(record[field], LIMITS[field]) : record[field] ?? null;
  for (const key of ['file_hash', 'domain', 'protocol', 'action']) if (out[key]) out[key] = out[key].toLowerCase();
  return out;
}

/** Splits a payload into items and parses each one. Returns { records: [{ record, raw }], errors: [{ line, reason }], received }. */
function parsePayload(sourceType, payload, options = {}) {
  const opts = { offsetMinutes: 0, now: Date.now(), hostname: null, ...options };
  let items = []; // [value, rawText]
  const fromObjects = (list) => list.map((v) => [v, typeof v === 'string' ? v : JSON.stringify(v)]);
  if (Array.isArray(payload)) items = fromObjects(payload);
  else if (payload && typeof payload === 'object') items = fromObjects(Array.isArray(payload.events) ? payload.events : [payload]);
  else {
    const text = String(payload ?? '').replace(/^\uFEFF/, '');
    const lines = text.split(/\r?\n/).filter((l) => l.trim());
    if (sourceType === 'windows_security' && /<Event[\s>]/.test(text)) items = text.split(/<\/Event>/).filter((x) => /<Event[\s>]/.test(x)).map((x) => [`${x.slice(x.search(/<Event[\s>]/))}</Event>`, x.trim()]);
    else if (/^\s*\[\s*[\]{]/.test(text)) { let list; try { list = JSON.parse(text); } catch { return { records: [], errors: [{ line: 1, reason: 'The file is not valid JSON.' }], received: 1 }; } items = fromObjects(list); }
    else if (/^\s*\{/.test(text)) {
      let whole = null; try { whole = JSON.parse(text); } catch { /* newline-delimited JSON */ }
      items = whole ? fromObjects([whole]) : lines.map((l) => { try { return [JSON.parse(l), l]; } catch { return [null, l]; } });
    } else if (lines[0] && lines[0].split(',').length >= 4 && /time|date/i.test(lines[0]) && !/^\d/.test(lines[0])) items = fromObjects(parseCsv(text));
    else items = lines.filter((l) => !l.startsWith('#')).map((l) => [l, l]);
  }
  const records = [], errors = [];
  items.forEach(([value, raw], index) => {
    let result;
    try {
      if (value === null) result = { error: 'Line is not valid JSON.' };
      else if (raw.length > MAX_LINE) result = { error: `Record is longer than ${MAX_LINE} characters.` };
      else if (typeof value === 'string') {
        if (sourceType === 'windows_security' && value.startsWith('<Event')) result = windowsRecord(windowsXml(value), opts);
        else result = LINES[sourceType] ? LINES[sourceType](value, opts) : { error: 'This source type needs JSON or CSV records.' };
      } else if (typeof value !== 'object') result = { error: 'Record must be an object.' };
      else result = STRUCTURED[sourceType](value, opts);
    } catch { result = { error: 'Record could not be parsed.' }; }
    if (result.error) errors.push({ line: index + 1, reason: result.error }); else records.push({ record: finish(result), raw: raw.slice(0, 4000) });
  });
  return { records, errors, received: items.length };
}

module.exports = { SOURCE_TYPES, CATEGORIES, OUTCOMES, SEVERITIES, FIELDS, toUtc, parseCsv, parsePayload, ipOf };
