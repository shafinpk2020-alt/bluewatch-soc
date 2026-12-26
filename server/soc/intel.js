'use strict';

const net = require('node:net');
const db = require('../db');
const config = require('../config');
const geo = require('./geo');
const { fail, json } = require('../utils/validate');

/*
 * Threat intelligence. API keys are read from .env and only ever sent to the provider from this process.
 * Only public addresses, domains and hashes are looked up; internal and documentation addresses never leave the host.
 */
const CACHE_HOURS = 24;
const HOSTNAME = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/;

function normalize(type, value) {
  let v = String(value ?? '').trim().toLowerCase().replaceAll('[.]', '.').replace(/^hxxp/, 'http');
  if (type === 'domain') v = v.replace(/\.$/, '');
  if (type === 'ip' && net.isIP(v)) return v;
  if (type === 'domain' && HOSTNAME.test(v)) return v;
  if (type === 'hash' && /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/.test(v)) return v;
  if (type === 'url' && v.length <= 2000 && /^https?:\/\/[^\s]+$/.test(v)) return v;
  return null;
}
function detectType(value) { return ['ip', 'hash', 'url', 'domain'].find((t) => normalize(t, value)) || null; }

async function getJson(url, headers) {
  const response = await fetch(url, { headers: { Accept: 'application/json', 'User-Agent': 'BlueWatch-SOC', ...headers }, signal: AbortSignal.timeout(10000), redirect: 'error' });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(response.status === 429 ? 'Provider rate limit reached.' : response.status === 401 || response.status === 403 ? 'Provider rejected the API key.' : `Provider returned HTTP ${response.status}.`);
  return response.json();
}
const PROVIDERS = {
  abuseipdb: {
    name: 'AbuseIPDB', types: ['ip'], key: () => config.abuseIpDbKey,
    async lookup(_type, value) {
      const body = await getJson(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`, { Key: config.abuseIpDbKey });
      const d = body?.data || {};
      const score = Number(d.abuseConfidenceScore) || 0;
      return { score, verdict: score >= 75 ? 'malicious' : score >= 25 ? 'suspicious' : 'no_known_threat', detail: { reports: d.totalReports, reporters: d.numDistinctUsers, country: d.countryCode, isp: d.isp, usage: d.usageType, domain: d.domain, tor: d.isTor, last_reported: d.lastReportedAt } };
    }
  },
  otx: {
    name: 'AlienVault OTX', types: ['ip', 'domain', 'hash'], key: () => config.otxKey,
    async lookup(type, value) {
      const section = type === 'ip' ? (net.isIPv6(value) ? 'IPv6' : 'IPv4') : type === 'domain' ? 'domain' : 'file';
      const body = await getJson(`https://otx.alienvault.com/api/v1/indicators/${section}/${encodeURIComponent(value)}/general`, { 'X-OTX-API-KEY': config.otxKey });
      const count = Number(body?.pulse_info?.count) || 0;
      return { score: Math.min(100, count * 10), verdict: count >= 5 ? 'malicious' : count ? 'suspicious' : 'no_known_threat', detail: { pulses: count, names: (body?.pulse_info?.pulses || []).slice(0, 5).map((p) => String(p.name).slice(0, 120)), country: body?.country_code || null, asn: body?.asn || null } };
    }
  }
};
const providerStatus = () => Object.entries(PROVIDERS).map(([id, p]) => ({ id, name: p.name, types: p.types, configured: Boolean(p.key()) }));

function localContext(type, value) {
  const field = { ip: '(src_ip=@v OR dst_ip=@v)', domain: 'domain=@v', hash: 'file_hash=@v', url: 'url=@v' }[type];
  const seen = db.prepare(`SELECT COUNT(*) events, MIN(event_time) first_seen, MAX(event_time) last_seen, COUNT(DISTINCT hostname) hosts, COUNT(DISTINCT username) users,
    SUM(outcome IN ('failure','denied')) failures FROM security_events WHERE ${field}`).get({ v: value });
  const ioc = db.prepare('SELECT * FROM iocs WHERE type=? AND value=?').get(type, value) || null;
  const alerts = type === 'ip' ? db.prepare('SELECT alert_id,alert_uid,title,severity,status,detected_at FROM detection_alerts WHERE src_ip=? ORDER BY detected_at DESC LIMIT 20').all(value) : db.prepare(`SELECT DISTINCT d.alert_id,d.alert_uid,d.title,d.severity,d.status,d.detected_at FROM detection_alerts d JOIN alert_events ae ON ae.alert_id=d.alert_id JOIN security_events s ON s.event_id=ae.event_id WHERE s.${field} ORDER BY d.detected_at DESC LIMIT 20`).all({ v: value });
  return { ...seen, failures: seen.failures || 0, ioc, alerts };
}

async function lookup({ type, value, adminId = null, refresh = false }) {
  const clean = normalize(type, value);
  if (!clean) fail(`That is not a valid ${type}.`);
  const external = type !== 'ip' || geo.isPublic(clean);
  const results = await Promise.all(Object.entries(PROVIDERS).map(async ([id, provider]) => {
    const base = { provider: id, name: provider.name };
    if (!provider.types.includes(type)) return { ...base, status: 'not_supported' };
    if (!provider.key()) return { ...base, status: 'not_configured' };
    if (!external) return { ...base, status: 'skipped', note: 'Internal and documentation addresses are never sent to a provider.' };
    const cached = !refresh && db.prepare("SELECT * FROM intel_lookups WHERE type=? AND value=? AND provider=? AND verdict<>'error' AND created_at>=datetime('now', ?) ORDER BY lookup_id DESC LIMIT 1").get(type, clean, id, `-${CACHE_HOURS} hours`);
    if (cached) return { ...base, status: 'ok', cached: true, checked_at: cached.created_at, verdict: cached.verdict, score: cached.score, detail: json(cached.detail, {}) };
    const save = (verdict, score, detail) => db.prepare('INSERT INTO intel_lookups (type,value,provider,verdict,score,detail,admin_id) VALUES (?,?,?,?,?,?,?)').run(type, clean, id, verdict, score, JSON.stringify(detail), adminId);
    try {
      const r = await provider.lookup(type, clean);
      save(r.verdict, r.score, r.detail);
      if (type === 'ip' && /^[A-Z]{2}$/.test(r.detail.country || '')) db.prepare("UPDATE security_events SET country=? WHERE src_ip=? AND country IS NULL AND data_origin='collected'").run(r.detail.country, clean);
      return { ...base, status: 'ok', cached: false, ...r };
    } catch (error) {
      const message = error.name === 'TimeoutError' ? 'Provider did not answer in 10 seconds.' : error.message === 'fetch failed' ? 'Provider could not be reached.' : error.message;
      save('error', null, { error: message });
      return { ...base, status: 'error', note: message };
    }
  }));
  const local = localContext(type, clean);
  db.prepare("INSERT INTO intel_lookups (type,value,provider,verdict,detail,admin_id) VALUES (?,?,'local',?,?,?)").run(type, clean, local.ioc?.active ? 'ioc_match' : 'no_ioc', JSON.stringify({ events: local.events, alerts: local.alerts.length }), adminId);
  const order = ['malicious', 'suspicious', 'no_known_threat'];
  const verdicts = results.filter((r) => r.status === 'ok').map((r) => r.verdict);
  const overall = local.ioc?.active ? 'known_ioc' : order.find((v) => verdicts.includes(v)) || 'unknown';
  return { type, value: clean, overall, providers: results, local };
}

/* ---------- Feeds: a fixed list, so a feed can never be pointed at an internal address ---------- */
const listParser = (threat) => (body) => body.split(/\r?\n/).map((l) => l.replace(/#.*/, '').trim()).filter((v) => net.isIP(v)).map((value) => ({ type: 'ip', value, threat_type: threat }));
const FEEDS = {
  feodo: { name: 'abuse.ch Feodo Tracker', description: 'Botnet command-and-control addresses.', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt', severity: 'high', confidence: 85, days: 30, parse: listParser('botnet_c2') },
  et_compromised: { name: 'Emerging Threats compromised IPs', description: 'Hosts reported as compromised.', url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', severity: 'medium', confidence: 60, days: 14, parse: listParser('compromised_host') },
  otx_pulses: { name: 'AlienVault OTX subscribed pulses', description: 'Indicators from pulses your OTX account follows. Needs OTX_API_KEY.', url: 'https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20', severity: 'high', confidence: 65, days: 30, needsKey: true,
    parse: (body) => (json(body, {}).results || []).flatMap((p) => (p.indicators || []).map((i) => {
      const type = { IPv4: 'ip', IPv6: 'ip', domain: 'domain', hostname: 'domain', 'FileHash-SHA256': 'hash', 'FileHash-MD5': 'hash', 'FileHash-SHA1': 'hash' }[i.type];
      return type ? { type, value: i.indicator, threat_type: 'otx_pulse', description: String(p.name).slice(0, 200) } : null;
    }).filter(Boolean)) }
};
for (const id of Object.keys(FEEDS)) db.prepare('INSERT OR IGNORE INTO intel_feeds (feed_id) VALUES (?)').run(id);
const listFeeds = () => db.prepare('SELECT * FROM intel_feeds').all().filter((r) => FEEDS[r.feed_id]).map((r) => { const f = FEEDS[r.feed_id]; return { ...r, name: f.name, description: f.description, host: new URL(f.url).host, needs_key: Boolean(f.needsKey), configured: !f.needsKey || Boolean(config.otxKey) }; });

const saveIoc = db.prepare(`INSERT INTO iocs (type,value,threat_type,severity,confidence,source,description,expires_at,data_origin,created_by) VALUES (@type,@value,@threat_type,@severity,@confidence,@source,@description,@expires_at,@data_origin,@created_by)
  ON CONFLICT(type,value) DO UPDATE SET threat_type=excluded.threat_type,severity=excluded.severity,confidence=excluded.confidence,source=excluded.source,description=COALESCE(excluded.description,description),expires_at=excluded.expires_at,active=1,updated_at=datetime('now')`);
function addIocs(items, meta) {
  let added = 0, invalid = 0;
  db.transaction(() => {
    for (const item of items) {
      const type = item.type || detectType(item.value);
      const value = type && normalize(type, item.value);
      if (!value) { invalid += 1; continue; }
      saveIoc.run({ threat_type: 'unspecified', severity: 'high', confidence: 70, source: 'manual', description: null, expires_at: null, data_origin: 'collected', created_by: null, ...meta, ...item, type, value });
      added += 1;
    }
  })();
  return { added, invalid };
}
async function syncFeed(id, adminId, fetcher = fetch) {
  const feed = FEEDS[id];
  if (!feed) fail('Feed not found.', 404);
  if (feed.needsKey && !config.otxKey) fail('Set OTX_API_KEY in .env and restart before syncing this feed.', 409);
  const finish = (status, count) => db.prepare("UPDATE intel_feeds SET last_sync_at=datetime('now'),last_status=?,last_count=? WHERE feed_id=?").run(status, count, id);
  try {
    const response = await fetcher(feed.url, { headers: { 'User-Agent': 'BlueWatch-SOC', ...(feed.needsKey ? { 'X-OTX-API-KEY': config.otxKey } : {}) }, signal: AbortSignal.timeout(20000), redirect: 'error' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = await response.text();
    if (body.length > 20_000_000) throw new Error('response too large');
    const expires = new Date(Date.now() + feed.days * 86400000).toISOString().slice(0, 19).replace('T', ' ');
    const result = addIocs(feed.parse(body).slice(0, 20000), { source: feed.name, severity: feed.severity, confidence: feed.confidence, expires_at: expires, created_by: adminId });
    finish('ok', result.added);
    return result;
  } catch (error) {
    finish(`failed: ${error.message}`.slice(0, 200), null);
    fail(`${feed.name} could not be synced: ${error.message}.`, 502);
  }
}

module.exports = { normalize, detectType, lookup, providerStatus, listFeeds, syncFeed, addIocs, FEEDS };
