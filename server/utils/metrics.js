'use strict';

const db = require('../db');
const { CRITICAL_FAILURES, boundedDays, displayBand, threatScore, addressContext } = require('./classify');

function stamp(date) {
  return date.toISOString().slice(0, 19).replace('T', ' ');
}

function sinceHours(hours) {
  return stamp(new Date(Date.now() - hours * 3600000));
}

function sinceDays(days) {
  return stamp(new Date(Date.now() - days * 86400000));
}

function getRule() {
  const rows = db.prepare("SELECT setting_key, setting_value FROM system_settings WHERE setting_key IN ('failure_threshold','window_minutes','last_analyzer_run_utc')").all();
  const values = Object.fromEntries(rows.map((row) => [row.setting_key, row.setting_value]));
  const threshold = Number(values.failure_threshold);
  const windowMinutes = Number(values.window_minutes);
  return {
    threshold: Number.isInteger(threshold) && threshold >= 3 && threshold <= 100 ? threshold : 5,
    window_minutes: Number.isInteger(windowMinutes) && windowMinutes >= 1 && windowMinutes <= 120 ? windowMinutes : 10,
    last_analyzer_run_utc: values.last_analyzer_run_utc || ''
  };
}

function fillHours(rows, hours) {
  const map = new Map(rows.map((row) => [row.hour, row]));
  const end = new Date();
  end.setUTCMinutes(0, 0, 0);
  const series = [];
  for (let offset = hours - 1; offset >= 0; offset -= 1) {
    const point = new Date(end.getTime() - offset * 3600000);
    const hour = `${point.toISOString().slice(0, 13).replace('T', ' ')}:00:00`;
    const row = map.get(hour);
    series.push({
      hour,
      total: Number(row?.total || 0),
      failures: Number(row?.failures || 0),
      successes: Number(row?.successes || 0)
    });
  }
  return series;
}

function fillDays(rows, days, field) {
  const map = new Map(rows.map((row) => [String(row.day).slice(0, 10), Number(row.total || 0)]));
  const today = new Date();
  const series = [];
  for (let offset = days - 1; offset >= 0; offset -= 1) {
    const point = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - offset));
    const day = point.toISOString().slice(0, 10);
    series.push({ day, [field]: map.get(day) || 0 });
  }
  return series;
}

function hourlyActivity(hours) {
  const since = sinceHours(hours);
  const rows = db.prepare(`SELECT strftime('%Y-%m-%d %H:00:00', event_time) hour, COUNT(*) total,
      SUM(outcome='failure') failures, SUM(outcome='success') successes
    FROM login_events WHERE event_time>=? GROUP BY hour`).all(since);
  return fillHours(rows, hours);
}

function buildSoc() {
  const rule = getRule();
  const since = sinceHours(24);
  const events24 = db.prepare(`SELECT COUNT(*) total, SUM(outcome='failure') failures, SUM(outcome='success') successes
    FROM login_events WHERE event_time>=?`).get(since);
  const totalEvents = db.prepare('SELECT COUNT(*) total FROM login_events').get().total;
  const bands = db.prepare(`SELECT
      SUM(CASE WHEN severity='high' AND failure_count>=? THEN 1 ELSE 0 END) critical,
      SUM(CASE WHEN severity='high' AND failure_count<? THEN 1 ELSE 0 END) high,
      SUM(CASE WHEN severity='medium' THEN 1 ELSE 0 END) medium,
      SUM(CASE WHEN severity='low' THEN 1 ELSE 0 END) low
    FROM alerts`).get(CRITICAL_FAILURES, CRITICAL_FAILURES);
  const activeThreats = db.prepare("SELECT COUNT(*) total FROM alerts WHERE status<>'resolved'").get().total;
  const blocked = db.prepare('SELECT COUNT(*) total FROM blocked_ips WHERE active=1').get().total;
  const openIncidents = db.prepare("SELECT COUNT(*) total FROM incidents WHERE status NOT IN ('resolved','closed')").get().total;
  const suspicious = db.prepare(`SELECT COUNT(*) total FROM (
      SELECT source_ip FROM login_events WHERE outcome='failure' AND event_time>=? GROUP BY source_ip HAVING COUNT(*)>=?
      UNION
      SELECT source_ip FROM alerts WHERE status<>'resolved'
    )`).get(since, rule.threshold).total;
  const origins = db.prepare('SELECT event_source, COUNT(*) total FROM login_events GROUP BY event_source').all();
  const topIps = db.prepare(`SELECT source_ip, COUNT(*) failures, COUNT(DISTINCT username) accounts
    FROM login_events WHERE outcome='failure' AND event_time>=?
    GROUP BY source_ip ORDER BY failures DESC, source_ip LIMIT 6`).all(since)
    .map((row) => ({ ...row, failures: Number(row.failures), accounts: Number(row.accounts), address_context: addressContext(row.source_ip) }));
  const topIps30d = db.prepare(`SELECT source_ip, COUNT(*) failures, COUNT(DISTINCT username) accounts
    FROM login_events WHERE outcome='failure' AND event_time>=?
    GROUP BY source_ip ORDER BY failures DESC, source_ip LIMIT 6`).all(sinceDays(30))
    .map((row) => ({ ...row, failures: Number(row.failures), accounts: Number(row.accounts), address_context: addressContext(row.source_ip) }));
  const alertCounts = db.prepare(`SELECT COUNT(*) total,
      SUM(CASE WHEN status='new' THEN 1 ELSE 0 END) new_count,
      SUM(CASE WHEN status='reviewing' THEN 1 ELSE 0 END) reviewing_count,
      SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END) resolved_count
    FROM alerts`).get();
  const incidentCounts = db.prepare(`SELECT COUNT(*) total,
      SUM(CASE WHEN status='new' THEN 1 ELSE 0 END) new_count,
      SUM(CASE WHEN status='investigating' THEN 1 ELSE 0 END) investigating_count,
      SUM(CASE WHEN status='escalated' THEN 1 ELSE 0 END) escalated_count,
      SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END) resolved_count,
      SUM(CASE WHEN status='closed' THEN 1 ELSE 0 END) closed_count
    FROM incidents`).get();
  const lastEvent = db.prepare('SELECT MAX(event_time) latest FROM login_events').get().latest || '';
  const loginDaily = db.prepare(`SELECT date(event_time) day, COUNT(*) total,
      SUM(outcome='failure') failures, SUM(outcome='success') successes
    FROM login_events WHERE event_time>=? GROUP BY date(event_time)`).all(sinceDays(6));
  const incidentDaily = db.prepare(`SELECT date(created_at) day, COUNT(*) total FROM incidents WHERE created_at>=? GROUP BY date(created_at)`).all(sinceDays(6));
  const alertsInDay = db.prepare('SELECT COUNT(*) total FROM alerts WHERE created_at>=?').get(since).total;
  return {
    data_origin: 'local_sqlite',
    rules: {
      ...rule,
      critical_failures: CRITICAL_FAILURES,
      scoring: 'Display band critical means a stored high-severity alert with at least 15 failures. The analyzer still records low, medium, or high.'
    },
    events_total: Number(totalEvents || 0),
    events_24h: Number(events24.total || 0),
    failed_24h: Number(events24.failures || 0),
    successful_24h: Number(events24.successes || 0),
    last_event_utc: lastEvent,
    bands: {
      critical: Number(bands.critical || 0),
      high: Number(bands.high || 0),
      medium: Number(bands.medium || 0),
      low: Number(bands.low || 0)
    },
    alerts_total: Number(alertCounts.total || 0),
    alerts_new: Number(alertCounts.new_count || 0),
    alerts_reviewing: Number(alertCounts.reviewing_count || 0),
    alerts_resolved: Number(alertCounts.resolved_count || 0),
    active_threats: Number(activeThreats || 0),
    suspicious_ips: Number(suspicious || 0),
    blocked_ips: Number(blocked || 0),
    open_incidents: Number(openIncidents || 0),
    incidents_total: Number(incidentCounts.total || 0),
    incidents_by_status: {
      new: Number(incidentCounts.new_count || 0),
      investigating: Number(incidentCounts.investigating_count || 0),
      escalated: Number(incidentCounts.escalated_count || 0),
      resolved: Number(incidentCounts.resolved_count || 0),
      closed: Number(incidentCounts.closed_count || 0)
    },
    health: 'operational',
    origins: origins.map((row) => ({ source: row.event_source, total: Number(row.total) })),
    hourly: hourlyActivity(24),
    login_daily: fillDays(loginDaily.map((row) => ({ day: row.day, total: row.total })), 7, 'ignored').map((slot) => {
      const match = loginDaily.find((row) => String(row.day).slice(0, 10) === slot.day);
      return { day: slot.day, total: Number(match?.total || 0), failures: Number(match?.failures || 0), successes: Number(match?.successes || 0) };
    }),
    incident_daily: fillDays(incidentDaily, 7, 'total'),
    top_ips: topIps,
    top_ips_30d: topIps30d,
    attack_types: [
      { key: 'failed_authentication', label: 'Failed authentication', count: Number(events24.failures || 0) },
      { key: 'successful_authentication', label: 'Successful authentication', count: Number(events24.successes || 0) },
      { key: 'repeated_failure_detection', label: 'Repeated-failure detection', count: Number(alertsInDay || 0) }
    ],
    notes: {
      telemetry: 'Counts are calculated from login events and analyzer alerts stored in this local database. Rows are sample data or simulator events, not an external sensor feed.',
      attack_types: 'Only authentication outcomes and repeated-failure detections are counted. Other attack categories are not inferred.',
      network: 'Destination addresses are not stored. Traffic charts count authentication events, not network bytes.',
      reputation: 'No external IP reputation or geolocation provider is connected.'
    }
  };
}

function threatPatterns(rawHours = 24) {
  const hours = [24, 168, 720].includes(Number(rawHours)) ? Number(rawHours) : 24;
  const rule = getRule();
  const since = sinceHours(hours);
  const groups = db.prepare(`SELECT username, source_ip, COUNT(*) failure_count, MIN(event_time) first_seen, MAX(event_time) last_seen
    FROM login_events WHERE outcome='failure' AND event_time>=?
    GROUP BY username, source_ip HAVING failure_count>=?
    ORDER BY failure_count DESC, source_ip LIMIT 100`).all(since, rule.threshold);
  const sameIp = db.prepare(`SELECT source_ip, COUNT(DISTINCT username) accounts, COUNT(*) attempts, SUM(outcome='failure') failures
    FROM login_events WHERE event_time>=? GROUP BY source_ip
    HAVING accounts>=2 AND failures>=? ORDER BY failures DESC LIMIT 50`).all(since, rule.threshold);
  const unusual = db.prepare(`SELECT username, source_ip, SUM(outcome='failure') failures, SUM(outcome='success') successes
    FROM login_events WHERE event_time>=? GROUP BY username, source_ip
    HAVING failures>=? AND successes>=1 ORDER BY failures DESC LIMIT 50`).all(since, rule.threshold);
  const ipThreats = db.prepare(`SELECT e.source_ip, COUNT(*) attempts, SUM(e.outcome='failure') failures,
      SUM(e.outcome='success') successes, COUNT(DISTINCT e.username) accounts, MAX(e.event_time) last_seen,
      EXISTS(SELECT 1 FROM blocked_ips b WHERE b.source_ip=e.source_ip AND b.active=1) is_blocked,
      (SELECT COUNT(*) FROM alerts a WHERE a.source_ip=e.source_ip AND a.status<>'resolved') open_alerts
    FROM login_events e WHERE e.event_time>=?
    GROUP BY e.source_ip HAVING failures>=1 ORDER BY failures DESC, e.source_ip LIMIT 50`).all(since);
  return {
    data_origin: 'local_sqlite',
    hours,
    rule,
    critical_failures: CRITICAL_FAILURES,
    scoring: 'Score is round(failure_count / (threshold x 3) x 100), capped at 100. It compares local failures with the saved rule. It is not an external threat score.',
    preview_note: `The groups below are ${hours}-hour totals from stored login events, including sample and simulator rows. They are not written as alerts. Stored alerts are created only when detection runs.`,
    groups: groups.map((row) => ({
      ...row,
      failure_count: Number(row.failure_count),
      score: threatScore(row.failure_count, rule.threshold),
      address_context: addressContext(row.source_ip),
      classification: `${hours}h_failure_total`
    })),
    same_ip: sameIp.map((row) => ({ ...row, accounts: Number(row.accounts), attempts: Number(row.attempts), failures: Number(row.failures), score: threatScore(row.failures, rule.threshold), address_context: addressContext(row.source_ip) })),
    unusual: unusual.map((row) => ({ ...row, failures: Number(row.failures), successes: Number(row.successes), score: threatScore(row.failures, rule.threshold), address_context: addressContext(row.source_ip) })),
    ip_threats: ipThreats.map((row) => ({
      source_ip: row.source_ip,
      attempts: Number(row.attempts),
      failures: Number(row.failures),
      successes: Number(row.successes),
      accounts: Number(row.accounts),
      last_seen: row.last_seen,
      is_blocked: Boolean(row.is_blocked),
      open_alerts: Number(row.open_alerts),
      score: threatScore(row.failures, rule.threshold),
      address_context: addressContext(row.source_ip)
    }))
  };
}

function collectReport(days) {
  const start = sinceDays(days);
  const events = db.prepare("SELECT COUNT(*) total, SUM(outcome='failure') failures, SUM(outcome='success') successes FROM login_events WHERE event_time>=?").get(start);
  const storedRows = db.prepare('SELECT severity, COUNT(*) total FROM alerts WHERE created_at>=? GROUP BY severity').all(start);
  const stored = { low: 0, medium: 0, high: 0 };
  for (const row of storedRows) stored[row.severity] = Number(row.total);
  const display = db.prepare(`SELECT
      SUM(CASE WHEN severity='high' AND failure_count>=? THEN 1 ELSE 0 END) critical,
      SUM(CASE WHEN severity='high' AND failure_count<? THEN 1 ELSE 0 END) high,
      SUM(CASE WHEN severity='medium' THEN 1 ELSE 0 END) medium,
      SUM(CASE WHEN severity='low' THEN 1 ELSE 0 END) low
    FROM alerts WHERE created_at>=?`).get(CRITICAL_FAILURES, CRITICAL_FAILURES, start);
  const top = db.prepare(`SELECT source_ip, COUNT(*) failures, SUM(outcome='success') successes, COUNT(DISTINCT username) accounts
    FROM login_events WHERE outcome='failure' AND event_time>=? GROUP BY source_ip ORDER BY failures DESC LIMIT 8`).all(start);
  const topUsers = db.prepare(`SELECT username, COUNT(*) total, SUM(outcome='failure') failures, SUM(outcome='success') successes
    FROM login_events WHERE event_time>=? GROUP BY username ORDER BY failures DESC, total DESC LIMIT 8`).all(start);
  const dailyRows = db.prepare(`SELECT date(event_time) day, COUNT(*) total, SUM(outcome='failure') failures, SUM(outcome='success') successes
    FROM login_events WHERE event_time>=? GROUP BY date(event_time) ORDER BY day`).all(start);
  const alerts = db.prepare(`SELECT alert_id, severity, username, source_ip, failure_count, status, first_seen_utc, last_seen_utc, created_at, resolution_note
    FROM alerts WHERE created_at>=? ORDER BY created_at DESC LIMIT 200`).all(start);
  const incidents = db.prepare(`SELECT incident_id, title, severity, status, source_ip, created_at, updated_at, resolution_note
    FROM incidents WHERE created_at>=? ORDER BY created_at DESC LIMIT 200`).all(start);
  const logins = db.prepare(`SELECT event_time, username, source_ip, outcome, event_source FROM login_events
    WHERE event_time>=? ORDER BY event_time DESC LIMIT 500`).all(start);
  const incidentStatus = { new: 0, investigating: 0, escalated: 0, resolved: 0, closed: 0 };
  for (const inc of incidents) {
    if (Object.hasOwn(incidentStatus, inc.status)) incidentStatus[inc.status] += 1;
  }
  return {
    days,
    start,
    generated_at: stamp(new Date()),
    events: { total: Number(events.total || 0), failures: Number(events.failures || 0), successes: Number(events.successes || 0) },
    alerts: stored,
    display_bands: {
      critical: Number(display.critical || 0),
      high: Number(display.high || 0),
      medium: Number(display.medium || 0),
      low: Number(display.low || 0)
    },
    incident_summary: incidentStatus,
    top_sources: top.map((row) => ({ source_ip: row.source_ip, failures: Number(row.failures), accounts: Number(row.accounts || 0), address_context: addressContext(row.source_ip) })),
    top_usernames: topUsers.map((row) => ({ username: row.username, total: Number(row.total), failures: Number(row.failures), successes: Number(row.successes) })),
    daily_breakdown: dailyRows.map((row) => ({ day: row.day, total: Number(row.total), failures: Number(row.failures), successes: Number(row.successes) })),
    alert_rows: alerts.map((row) => ({ ...row, display_band: displayBand(row.severity, row.failure_count) })),
    incidents,
    logins
  };
}

module.exports = {
  sinceHours,
  sinceDays,
  getRule,
  hourlyActivity,
  buildSoc,
  threatPatterns,
  collectReport,
  addressContext,
  displayBand
};
