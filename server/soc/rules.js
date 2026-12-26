'use strict';

/*
 * Detection rule catalogue. Each rule is a heuristic: it flags behaviour worth investigating, not a confirmed attack.
 * evaluate(ctx, params) returns candidates: { key, events, title, srcIp, target, username, hostname, severity?, evidence, minFresh? }
 *   key       groups repeat activity into one alert
 *   minFresh  how many not-yet-alerted events are needed before a NEW alert opens for the same key
 */
const uniq = (list) => [...new Set(list.filter((v) => v !== null && v !== undefined && v !== ''))];
const ms = (event) => Date.parse(`${event.event_time.replace(' ', 'T')}Z`);

function group(events, keyOf) {
  const map = new Map();
  for (const event of events) {
    const key = keyOf(event);
    if (key === null) continue;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(event);
  }
  return map;
}
/** Sliding-window bursts, linear in the number of events. Measures a count, a distinct count or a sum; overlapping windows merge. */
function bursts(events, minutes, threshold, { distinctBy, sumOf } = {}) {
  const span = minutes * 60000, found = [], counts = new Map();
  let left = 0, sum = 0;
  const add = (e, sign) => {
    if (distinctBy) { const k = distinctBy(e); const n = (counts.get(k) || 0) + sign; if (n) counts.set(k, n); else counts.delete(k); }
    sum += sign * (sumOf ? sumOf(e) : 1);
  };
  for (let right = 0; right < events.length; right += 1) {
    add(events[right], 1);
    while (ms(events[right]) - ms(events[left]) > span) { add(events[left], -1); left += 1; }
    const value = distinctBy ? counts.size : sum;
    if (value < threshold) continue;
    const last = found.at(-1);
    if (last && left <= last.end) { last.end = right; last.peak = Math.max(last.peak, value); } else found.push({ start: left, end: right, peak: value });
  }
  return found.map((b) => ({ events: events.slice(b.start, b.end + 1), peak: b.peak }));
}
const distinct = (field) => (list) => new Set(list.map((e) => e[field])).size;
const step = (base, peak, threshold) => {
  const order = ['low', 'medium', 'high', 'critical'];
  return order[Math.min(3, order.indexOf(base) + (peak >= threshold * 5 ? 2 : peak >= threshold * 3 ? 1 : 0))];
};
const common = (events) => ({
  srcIp: uniq(events.map((e) => e.src_ip))[0] || null, username: uniq(events.map((e) => e.username))[0] || null,
  hostname: uniq(events.map((e) => e.hostname))[0] || null
});
const asset = (events) => uniq(events.map((e) => e.hostname))[0] || uniq(events.map((e) => e.dst_ip))[0] || uniq(events.map((e) => e.username))[0] || 'BlueWatch';
const label = (action) => { const t = action.replaceAll('_', ' '); return t[0].toUpperCase() + t.slice(1); };
const failures = "category='authentication' AND outcome='failure'";

const PROCESS_PATTERNS = [
  ['Encoded PowerShell command', /powershell(?:\.exe)?\b.{0,200}\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}/i, 'high', 'T1059.001'],
  ['PowerShell download cradle', /(?:downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient)/i, 'high', 'T1059.001'],
  ['Credential dumping tool or LSASS access', /(?:mimikatz|sekurlsa|procdump.{0,80}lsass|comsvcs\.dll.{0,40}minidump)/i, 'critical', 'T1003.001'],
  ['Shadow copy or recovery deletion', /(?:vssadmin.{0,40}delete\s+shadows|wmic.{0,40}shadowcopy.{0,20}delete|bcdedit.{0,60}recoveryenabled\s+no)/i, 'critical', 'T1490'],
  ['File download through certutil or bitsadmin', /(?:certutil.{0,60}-urlcache|bitsadmin.{0,60}\/transfer)/i, 'high', 'T1105'],
  ['Script run through a signed system binary', /(?:mshta(?:\.exe)?\s+(?:https?:|javascript:|vbscript:)|rundll32(?:\.exe)?\s+javascript:|regsvr32.{0,60}\/i:https?:)/i, 'high', 'T1218'],
  ['Reverse shell pattern', /(?:\/dev\/tcp\/|\bnc(?:at)?\b.{0,40}\s-e\s|bash\s+-i\s+>&)/i, 'critical', 'T1059'],
  ['Remote script piped to a shell', /(?:curl|wget)\b.{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i, 'high', 'T1059']
];
const WEB_PATTERNS = [
  ['SQL injection', /(?:union(?:\s|\+|%20|\/\*.{0,10}\*\/)+(?:all(?:\s|\+|%20)+)?select|(?:'|%27)(?:\s|\+|%20)*(?:or|and)(?:\s|\+|%20)+[\w'"%]{1,20}(?:\s|\+|%20)*(?:=|%3d)|sleep\(\d+\)|information_schema)/i],
  ['Cross-site scripting', /(?:<|%3c)(?:\/|%2f)?script|(?:javascript|vbscript)(?::|%3a)|onerror(?:=|%3d)/i],
  ['Path traversal', /(?:\.\.(?:\/|\\|%2f|%5c)){2,}|\/etc\/passwd|win\.ini/i],
  ['Command injection', /(?:;|%3b|\||%7c|`|\$\()(?:\s|\+|%20)*(?:cat|id|whoami|wget|curl|uname|nc)\b/i],
  ['JNDI / Log4Shell lookup', /\$(?:\{|%7b)jndi(?::|%3a)/i],
  ['Web shell or secrets probe', /\/(?:shell|cmd|c99|r57|wso)\.(?:php|jsp|aspx?)|\/\.(?:env|git\/config)\b/i]
];
const CRITICAL_PATHS = /^(?:\/etc\/(?:passwd|shadow|sudoers|crontab|ssh\/sshd_config)|\/root\/\.ssh\/|\/home\/[^/]+\/\.ssh\/authorized_keys|\/etc\/(?:cron\.d|systemd\/system)\/|[a-z]:\\windows\\system32\\(?:drivers\\etc\\hosts|config\\sam|tasks\\))/i;
const ADMIN_GROUP = /\b(?:domain admins|enterprise admins|administrators|sudo|wheel|root|backup operators)\b/i;

const P = (label, min, max, value) => ({ label, min, max, value });
const RULES = {
  'BW-001': {
    name: 'Brute-force login attempts', category: 'Credential Access', severity: 'medium', techniques: ['T1110.001'],
    description: 'One source repeatedly fails to sign in to the same account inside a short window.',
    params: { threshold: P('Failed attempts', 3, 500, 5), window_minutes: P('Window (minutes)', 1, 1440, 10) },
    steps: ['Confirm whether the account owner was signing in at that time.', 'Check for a successful sign-in from the same source after the failures.', 'Look up the source IP reputation and other accounts it touched.', 'If unexplained, reset the credential and confirm MFA is enforced.'],
    evaluate: (ctx, p) => [...group(ctx.select(failures, p.window_minutes), (e) => (e.src_ip && e.username ? `${e.src_ip}|${e.username.toLowerCase()}` : null))].flatMap(([key, list]) => bursts(list, p.window_minutes, p.threshold).map((b) => ({
      key, events: b.events, ...common(b.events), target: asset(b.events), severity: step(ctx.severity, b.peak, p.threshold), minFresh: p.threshold,
      title: `Possible brute force against ${b.events[0].username} from ${b.events[0].src_ip}`, evidence: { failed_attempts: b.events.length, peak_in_window: b.peak, protocols: uniq(b.events.map((e) => e.protocol)) } })))
  },
  'BW-002': {
    name: 'Failed sign-ins across multiple accounts', category: 'Credential Access', severity: 'high', techniques: ['T1110.003'],
    description: 'One source fails to sign in to several different accounts, consistent with password spraying or credential stuffing.',
    params: { accounts: P('Distinct accounts', 2, 200, 4), window_minutes: P('Window (minutes)', 1, 1440, 30) },
    steps: ['List every account targeted and check each for a later success.', 'Determine whether the source is a shared gateway or proxy with legitimate users.', 'Check the source IP reputation.', 'Force resets for any account that signed in successfully from this source.'],
    evaluate: (ctx, p) => [...group(ctx.select(failures, p.window_minutes), (e) => (e.username ? e.src_ip : null))].flatMap(([key, list]) => bursts(list, p.window_minutes, p.accounts, { distinctBy: (e) => e.username.toLowerCase() }).map((b) => ({
      key, events: b.events, ...common(b.events), username: null, target: asset(b.events), severity: step(ctx.severity, b.peak, p.accounts), minFresh: p.accounts,
      title: `Failed sign-ins to ${b.peak} accounts from ${key}`, evidence: { accounts: uniq(b.events.map((e) => e.username)).slice(0, 30), failed_attempts: b.events.length } })))
  },
  'BW-003': {
    name: 'Suspicious login location', category: 'Initial Access', severity: 'medium', techniques: ['T1078'],
    description: 'A successful sign-in from a country the account has not used before, or two countries too close together in time. Needs country data on events.',
    params: { history_days: P('Baseline (days)', 1, 180, 30), travel_hours: P('Two-country window (hours)', 1, 72, 4) },
    steps: ['Contact the user through a known channel to confirm travel or VPN use.', 'Compare device and user agent with previous sign-ins.', 'Review what the session did after sign-in.', 'If not confirmed, revoke sessions and reset the credential.'],
    evaluate: (ctx, p) => ctx.select("category='authentication' AND outcome='success' AND country IS NOT NULL AND username IS NOT NULL", 0).flatMap((e) => {
      const past = ctx.all(`SELECT event_id, country, MAX(event_time) last FROM security_events WHERE username=? AND data_origin=? AND category='authentication' AND outcome='success' AND country IS NOT NULL
        AND event_time<? AND event_time>=datetime(?, ?) GROUP BY country`, e.username, e.data_origin, e.event_time, e.event_time, `-${p.history_days} days`);
      if (!past.length) return [];
      const recent = past.find((r) => r.country !== e.country && Date.parse(`${e.event_time.replace(' ', 'T')}Z`) - Date.parse(`${r.last.replace(' ', 'T')}Z`) <= p.travel_hours * 3600000);
      const isNew = !past.some((r) => r.country === e.country);
      if (!recent && !isNew) return [];
      return [{ key: `${e.username.toLowerCase()}|${e.country}`, events: [e], ...common([e]), target: asset([e]), severity: recent && isNew ? 'high' : ctx.severity,
        title: `Unusual sign-in location (${e.country}) for ${e.username}`, evidence: { country: e.country, usual_countries: past.map((r) => r.country), rapid_change_from: recent?.country || null } }];
    })
  },
  'BW-004': {
    name: 'Privilege escalation indicators', category: 'Privilege Escalation', severity: 'high', techniques: ['T1548.003', 'T1098'],
    description: 'Denied or failed sudo/su, an account added to an administrative group, or a new UID 0 account.',
    params: { failed_threshold: P('Failed sudo/su attempts', 1, 50, 3), window_minutes: P('Window (minutes)', 1, 1440, 30) },
    steps: ['Match the change to an approved ticket.', 'Identify who made the change and from which session.', 'Remove unapproved group membership.', 'Review commands run by the account since the change.'],
    evaluate: (ctx, p) => {
      const rows = ctx.select("(category='privilege' OR (action='account_created' AND event_code='uid_0'))", p.window_minutes);
      const direct = rows.filter((e) => e.action === 'sudo_denied' || e.event_code === 'uid_0' || (e.action === 'group_member_added' && ADMIN_GROUP.test(e.message || '')));
      const out = [...group(direct, (e) => `${e.hostname}|${e.username}|${e.action}`)].map(([key, list]) => ({ key, events: list, ...common(list), target: asset(list), severity: list.some((e) => e.event_code === 'uid_0') ? 'critical' : ctx.severity, title: `Privilege escalation indicator: ${list[0].action.replaceAll('_', ' ')} (${list[0].username || 'unknown'})`, evidence: { actions: uniq(list.map((e) => e.message)).slice(0, 10) } }));
      for (const [key, list] of group(rows.filter((e) => ['sudo_failed', 'su_failed'].includes(e.action)), (e) => `${e.hostname}|${e.username}|failed`)) for (const b of bursts(list, p.window_minutes, p.failed_threshold)) out.push({ key, events: b.events, ...common(b.events), target: asset(b.events), minFresh: p.failed_threshold, title: `Repeated failed privilege elevation by ${list[0].username || 'unknown'}`, evidence: { failed_attempts: b.events.length } });
      return out;
    }
  },
  'BW-005': {
    name: 'Unauthorized access attempts', category: 'Initial Access', severity: 'medium', techniques: ['T1595.003'],
    description: 'One source is repeatedly denied (HTTP 401/403 or access-denied events) while requesting protected resources.',
    params: { threshold: P('Denied requests', 3, 1000, 10), window_minutes: P('Window (minutes)', 1, 1440, 10) },
    steps: ['Review the resources requested and whether any request succeeded.', 'Check whether a misconfigured client or expired token explains it.', 'Look up the source IP.', 'Tighten exposure of the targeted path if it should not be public.'],
    evaluate: (ctx, p) => [...group(ctx.select("outcome='denied' AND category IN ('web','file','application','authentication')", p.window_minutes), (e) => e.src_ip || (e.username ? `user:${e.username}` : null))].flatMap(([key, list]) => bursts(list, p.window_minutes, p.threshold).map((b) => ({
      key, events: b.events, ...common(b.events), target: asset(b.events), severity: step(ctx.severity, b.peak, p.threshold), minFresh: p.threshold, title: `${b.events.length} denied requests from ${key}`, evidence: { resources: uniq(b.events.map((e) => e.url || e.file_path)).slice(0, 20) } })))
  },
  'BW-006': {
    name: 'Port scanning indicators', category: 'Discovery', severity: 'medium', techniques: ['T1046', 'T1595'],
    description: 'One source contacts many distinct ports, or the same port on many hosts, in a short window.',
    params: { ports: P('Distinct host:port targets', 5, 5000, 15), window_minutes: P('Window (minutes)', 1, 1440, 5) },
    steps: ['Check whether the source is an approved vulnerability scanner.', 'Identify which ports answered.', 'Look for follow-up connections or sign-ins from the same source.', 'If internal, examine the scanning host for compromise.'],
    evaluate: (ctx, p) => [...group(ctx.select("category='network' AND dst_port IS NOT NULL", p.window_minutes), (e) => e.src_ip)].flatMap(([key, list]) => bursts(list, p.window_minutes, p.ports, { distinctBy: (e) => `${e.dst_ip}:${e.dst_port}` }).map((b) => ({
      key, events: b.events, ...common(b.events), username: null, target: asset(b.events.filter((e) => e.dst_ip).map((e) => ({ dst_ip: e.dst_ip }))), severity: step(ctx.severity, b.peak, p.ports), minFresh: p.ports, title: `Possible port scan from ${key} (${distinct('dst_port')(b.events)} ports)`, evidence: { ports: uniq(b.events.map((e) => e.dst_port)).sort((x, y) => x - y).slice(0, 60), hosts: uniq(b.events.map((e) => e.dst_ip)).slice(0, 20), blocked: b.events.filter((e) => e.outcome === 'denied').length } })))
  },
  'BW-007': {
    name: 'Suspicious process execution', category: 'Execution', severity: 'high', techniques: ['T1059', 'T1059.001', 'T1218', 'T1105', 'T1003.001', 'T1490'],
    description: 'A command line matches a pattern often used by attackers, such as encoded PowerShell, LSASS dumping or shadow-copy deletion.',
    params: { window_minutes: P('Grouping window (minutes)', 1, 1440, 60) },
    steps: ['Read the full command line and parent process.', 'Confirm with the user or administrator whether it was intended.', 'Collect the script or binary and its hash.', 'Isolate the endpoint if execution is unexplained.'],
    evaluate: (ctx) => {
      const hits = ctx.select('command_line IS NOT NULL', 0).flatMap((e) => { const m = PROCESS_PATTERNS.find(([, re]) => re.test(e.command_line)); return m ? [{ e, name: m[0], severity: m[2], technique: m[3] }] : []; });
      return [...group(hits.map((h) => ({ ...h.e, hit: h })), (e) => `${e.hostname}|${e.username}|${e.hit.name}`)].map(([key, list]) => ({ key, events: list, ...common(list), target: asset(list), severity: list[0].hit.severity, techniques: [list[0].hit.technique], title: `${list[0].hit.name} on ${list[0].hostname || 'unknown host'}`, evidence: { pattern: list[0].hit.name, command_lines: uniq(list.map((e) => e.command_line)).slice(0, 5), parent_processes: uniq(list.map((e) => e.parent_process)) } }));
    }
  },
  'BW-008': {
    name: 'Malware indicators', category: 'Execution', severity: 'high', techniques: ['T1204.002'],
    description: 'An antimalware product reported a detection, or a file hash matches an active indicator of compromise.',
    params: { window_minutes: P('Grouping window (minutes)', 1, 1440, 60) },
    steps: ['Confirm whether the product blocked or only reported the file.', 'Check the file hash with threat intelligence.', 'Search for the same hash on other endpoints.', 'Isolate and scan the endpoint if the file ran.'],
    evaluate: (ctx) => [...group(ctx.select("(category='malware' OR file_hash IS NOT NULL)", 0).filter((e) => e.category === 'malware' || ctx.ioc('hash', e.file_hash)), (e) => `${e.hostname}|${e.file_hash || e.file_path || e.message}`)].map(([key, list]) => {
      const ioc = ctx.ioc('hash', list[0].file_hash);
      return { key, events: list, ...common(list), target: asset(list), severity: ioc ? 'critical' : ctx.severity, title: `Malware indicator on ${list[0].hostname || 'unknown host'}`, evidence: { reports: uniq(list.map((e) => e.message)).slice(0, 5), file_hash: list[0].file_hash, matched_ioc: ioc ? `${ioc.threat_type} (${ioc.source})` : null } };
    })
  },
  'BW-009': {
    name: 'Unusual outbound data volume', category: 'Exfiltration', severity: 'high', techniques: ['T1048'],
    description: 'An internal address sends more data to one external address than the configured limit.',
    params: { megabytes: P('Outbound megabytes', 1, 100000, 500), window_minutes: P('Window (minutes)', 1, 1440, 60) },
    steps: ['Identify the application and user behind the transfer.', 'Check whether the destination is an approved backup or cloud service.', 'Compare with normal volume for this host.', 'Contain the host if the transfer is unexplained.'],
    evaluate: (ctx, p) => [...group(ctx.select("category='network' AND bytes_out>0", p.window_minutes).filter((e) => ctx.internal(e.src_ip) && e.dst_ip && !ctx.internal(e.dst_ip)), (e) => `${e.src_ip}|${e.dst_ip}`)].flatMap(([key, list]) => bursts(list, p.window_minutes, p.megabytes, { sumOf: (e) => e.bytes_out / 1048576 }).map((b) => ({
      key, events: b.events, ...common(b.events), target: b.events[0].hostname || b.events[0].src_ip, title: `${Math.round(b.peak)} MB sent from ${b.events[0].src_ip} to ${b.events[0].dst_ip}`, evidence: { megabytes: Math.round(b.peak), destination: b.events[0].dst_ip, ports: uniq(b.events.map((e) => e.dst_port)) } })))
  },
  'BW-010': {
    name: 'Suspicious file modifications', category: 'Impact', severity: 'high', techniques: ['T1565.001', 'T1486', 'T1098.004'],
    description: 'A sensitive system file changed, or one host changed an unusually large number of files quickly.',
    params: { mass_threshold: P('Files changed (mass change)', 10, 10000, 50), window_minutes: P('Window (minutes)', 1, 1440, 5) },
    steps: ['Match the change to a deployment or maintenance window.', 'Compare the file with a known-good copy.', 'Identify the process and account that made the change.', 'For mass changes, isolate the host and check for ransom notes or new extensions.'],
    evaluate: (ctx, p) => {
      const rows = ctx.select("category='file' AND action NOT IN ('file_accessed','file_access_denied')", p.window_minutes);
      const out = [...group(rows.filter((e) => CRITICAL_PATHS.test(e.file_path || '')), (e) => `${e.hostname}|${e.file_path}`)].map(([key, list]) => ({ key, events: list, ...common(list), target: asset(list), techniques: [/authorized_keys/.test(list[0].file_path) ? 'T1098.004' : 'T1565.001'], title: `Sensitive file changed: ${list[0].file_path}`, evidence: { file: list[0].file_path, processes: uniq(list.map((e) => e.process_name)), users: uniq(list.map((e) => e.username)) } }));
      for (const [host, list] of group(rows, (e) => e.hostname)) for (const b of bursts(list, p.window_minutes, p.mass_threshold, { distinctBy: (e) => e.file_path })) out.push({ key: `${host}|mass`, events: b.events, ...common(b.events), target: host, severity: 'critical', techniques: ['T1486'], minFresh: p.mass_threshold, title: `${b.peak} files changed in ${p.window_minutes} minutes on ${host}`, evidence: { files_changed: b.peak, sample: uniq(b.events.map((e) => e.file_path)).slice(0, 10) } });
      return out;
    }
  },
  'BW-011': {
    name: 'Account compromise indicators', category: 'Credential Access', severity: 'critical', techniques: ['T1110', 'T1078'],
    description: 'A successful sign-in follows repeated failures from the same source for the same account.',
    params: { failures: P('Failures before success', 2, 200, 5), window_minutes: P('Window (minutes)', 1, 1440, 30) },
    steps: ['Contact the user immediately through a known channel.', 'Revoke active sessions and reset the credential.', 'Review all activity by the account after the successful sign-in.', 'Check for new MFA devices, mail rules, keys or group changes.'],
    evaluate: (ctx, p) => [...group(ctx.select("category='authentication' AND outcome IN ('success','failure')", p.window_minutes), (e) => (e.src_ip && e.username ? `${e.src_ip}|${e.username.toLowerCase()}` : null))].flatMap(([key, list]) => list.flatMap((e, i) => {
      if (e.outcome !== 'success') return [];
      const prior = [];
      for (let j = i - 1; j >= 0 && list[j].outcome === 'failure' && ms(e) - ms(list[j]) <= p.window_minutes * 60000; j -= 1) prior.unshift(list[j]);
      return prior.length < p.failures ? [] : [{ key, events: [...prior, e], ...common([e]), target: asset([e]), title: `Possible account compromise: ${e.username} signed in after ${prior.length} failures`, evidence: { failures_before_success: prior.length, success_at: e.event_time } }];
    }))
  },
  'BW-012': {
    name: 'Web application attack indicators', category: 'Initial Access', severity: 'medium', techniques: ['T1190'],
    description: 'A requested URL contains a pattern associated with SQL injection, XSS, traversal, command injection or similar probes.',
    params: { window_minutes: P('Grouping window (minutes)', 1, 1440, 60), high_threshold: P('Matches for high severity', 2, 1000, 10) },
    steps: ['Check the response codes: a 200 needs closer review than a 403 or 404.', 'Review application and database logs at the same time.', 'Confirm the targeted parameter is validated and parameterized.', 'Check for new files or processes on the web server.'],
    evaluate: (ctx, p) => [...group(ctx.select('url IS NOT NULL', 0).flatMap((e) => { const m = WEB_PATTERNS.find(([, re]) => re.test(e.url) || re.test(e.user_agent || '')); return m ? [{ ...e, hit: m[0] }] : []; }), (e) => `${e.src_ip}|${e.hostname}`)].map(([key, list]) => ({
      key, events: list, ...common(list), target: asset(list), severity: list.length >= p.high_threshold || list.some((e) => e.http_status === 200 && e.hit !== 'Cross-site scripting') ? 'high' : ctx.severity, title: `Web attack pattern from ${list[0].src_ip}: ${uniq(list.map((e) => e.hit)).join(', ')}`, evidence: { patterns: uniq(list.map((e) => e.hit)), urls: uniq(list.map((e) => e.url)).slice(0, 8), response_codes: uniq(list.map((e) => e.http_status)) } }))
  },
  'BW-013': {
    name: 'Connection to an uncommon port', category: 'Command and Control', severity: 'medium', techniques: ['T1571'],
    description: 'An allowed outbound connection uses a port often seen in remote-access tooling.',
    params: { window_minutes: P('Grouping window (minutes)', 1, 1440, 60) },
    steps: ['Identify the process that opened the connection.', 'Check the destination reputation.', 'Look for regular, repeated connections (beaconing).', 'Block the destination if there is no business use.'],
    evaluate: (ctx) => [...group(ctx.select("category='network' AND outcome='allowed' AND dst_port IN (1337,4444,5555,6666,6667,9001,31337)", 0).filter((e) => ctx.internal(e.src_ip) && !ctx.internal(e.dst_ip)), (e) => `${e.src_ip}|${e.dst_ip}|${e.dst_port}`)].map(([key, list]) => ({ key, events: list, ...common(list), target: list[0].hostname || list[0].src_ip, title: `Outbound connection from ${list[0].src_ip} to ${list[0].dst_ip}:${list[0].dst_port}`, evidence: { destination: list[0].dst_ip, port: list[0].dst_port, connections: list.length } }))
  },
  'BW-014': {
    name: 'Indicator of compromise match', category: 'Command and Control', severity: 'high', techniques: ['T1071'],
    description: 'An IP address or domain in an event matches an active indicator in the threat intelligence store.',
    params: { min_confidence: P('Minimum IOC confidence', 0, 100, 50) },
    steps: ['Read the indicator source, age and confidence.', 'Determine direction: inbound probe or outbound connection.', 'For outbound traffic, examine the internal host first.', 'Hunt for the same indicator across all logs.'],
    evaluate: (ctx, p) => [...group(ctx.select('(src_ip IS NOT NULL OR dst_ip IS NOT NULL OR domain IS NOT NULL)', 0).flatMap((e) => {
      const ioc = [ctx.ioc('ip', e.dst_ip), ctx.ioc('ip', e.src_ip), ctx.ioc('domain', e.domain)].find((x) => x && x.confidence >= p.min_confidence);
      return ioc ? [{ ...e, ioc }] : [];
    }), (e) => `${e.ioc.type}:${e.ioc.value}|${e.hostname || ''}`)].map(([key, list]) => ({ key, events: list, ...common(list), target: asset(list), severity: list[0].ioc.severity === 'critical' ? 'critical' : ctx.severity, title: `Known indicator observed: ${list[0].ioc.value}`, evidence: { indicator: list[0].ioc.value, threat_type: list[0].ioc.threat_type, source: list[0].ioc.source, confidence: list[0].ioc.confidence } }))
  },
  'BW-015': {
    name: 'Security logging or protection disabled', category: 'Defense Impairment', severity: 'high', techniques: ['T1685.005', 'T1685'],
    description: 'The Windows security log was cleared or real-time protection was turned off.',
    params: { window_minutes: P('Grouping window (minutes)', 1, 1440, 60) },
    steps: ['Identify the account that made the change.', 'Recover the missing period from central logs.', 'Treat other activity on the host around that time as suspect.', 'Restore logging and protection.'],
    evaluate: (ctx) => [...group(ctx.select("action IN ('audit_log_cleared','protection_disabled')", 0), (e) => `${e.hostname}|${e.action}`)].map(([key, list]) => ({ key, events: list, ...common(list), target: asset(list), techniques: [list[0].action === 'audit_log_cleared' ? 'T1685.005' : 'T1685'], title: `${label(list[0].action)} on ${list[0].hostname || 'unknown host'}`, evidence: { by: list[0].username } }))
  },
  'BW-016': {
    name: 'New account or persistence mechanism', category: 'Persistence', severity: 'medium', techniques: ['T1136', 'T1543.003', 'T1053.005'],
    description: 'A user account, Windows service or scheduled task was created.',
    params: { window_minutes: P('Grouping window (minutes)', 1, 1440, 60) },
    steps: ['Match the change to an approved request.', 'Review the binary or script the service or task runs.', 'Check who created it and from where.', 'Remove it if it is not approved.'],
    evaluate: (ctx) => [...group(ctx.select("action IN ('account_created','service_installed','scheduled_task_created')", 0), (e) => `${e.hostname}|${e.action}|${e.message}`)].map(([key, list]) => ({ key, events: list, ...common(list), target: asset(list), techniques: [{ account_created: 'T1136', service_installed: 'T1543.003', scheduled_task_created: 'T1053.005' }[list[0].action]], title: `${label(list[0].action)} on ${list[0].hostname || 'unknown host'}`, evidence: { detail: list[0].message, by: list[0].username } }))
  }
};
const LEGACY_RULE = { name: 'Python sliding-window analyzer', category: 'Credential Access', severity: 'medium', techniques: ['T1110.001'], description: 'The original analyzer.py detector over simulated login events. Its thresholds are set in System Administration.', params: {}, steps: ['Confirm whether the account owner was signing in at that time.', 'Check for a later successful sign-in from the same source.', 'Record findings and classify the alert.'] };

const describe = (ruleId) => RULES[ruleId] || (ruleId === 'BW-000' ? LEGACY_RULE : null);
const defaults = (rule) => Object.fromEntries(Object.entries(rule.params).map(([k, v]) => [k, v.value]));
module.exports = { RULES, LEGACY_RULE, describe, defaults, bursts };
