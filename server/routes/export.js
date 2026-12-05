'use strict';

const express = require('express');
const db = require('../db');
const { requireAdmin } = require('../middleware/auth');
const { boundedDays } = require('../utils/classify');
const { collectReport, sinceDays } = require('../utils/metrics');
const { buildPdf } = require('../utils/pdf');

function csvCell(value) {
  let text = String(value ?? '');
  if (/^[ \t\r]*[=+\-@]|^[\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

function sendCsv(res, filename, header, rows) {
  const lines = [header.map(csvCell).join(','), ...rows.map((row) => row.map(csvCell).join(','))];
  res.set({ 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="${filename}"`, 'Cache-Control': 'no-store' });
  res.send(`\uFEFF${lines.join('\r\n')}`);
}

function wrap(text, width = 92) {
  const words = String(text).split(/\s+/).filter(Boolean);
  const lines = [];
  let line = '';
  for (const word of words) {
    const piece = word.length > width ? word.slice(0, width) : word;
    if (!line) line = piece;
    else if (line.length + 1 + piece.length <= width) line += ` ${piece}`;
    else { lines.push(line); line = piece; }
  }
  if (line) lines.push(line);
  return lines.length ? lines : [''];
}

function reportLines(dataset, report) {
  const lines = [
    'BlueWatch security report',
    `Window: last ${report.days} day(s), from ${report.start} UTC`,
    `Generated: ${report.generated_at} UTC`,
    'Source: local SQLite login events and analyzer alerts.',
    'Sample data and simulator events are included. This is not an external threat feed.',
    ''
  ];
  if (dataset === 'summary' || dataset === 'logins') {
    lines.push(`Events: ${report.events.total}    Failed: ${report.events.failures}    Successful: ${report.events.successes}`);
    lines.push(`Stored alerts: low ${report.alerts.low}, medium ${report.alerts.medium}, high ${report.alerts.high}`);
    lines.push(`Display bands: critical ${report.display_bands.critical}, high ${report.display_bands.high}, medium ${report.display_bands.medium}, low ${report.display_bands.low}`);
    lines.push('Critical is a display band for stored high alerts with 15 or more failures.');
    lines.push('');
  }
  if (dataset === 'summary' || dataset === 'threats') {
    lines.push('Top sources by failed sign-ins');
    if (!report.top_sources.length) lines.push('None in this window.');
    for (const row of report.top_sources) lines.push(`${row.source_ip}  failures ${row.failures}  ${row.address_context}`);
    lines.push('');
    lines.push('Stored analyzer alerts');
    if (!report.alert_rows.length) lines.push('None in this window.');
    for (const row of report.alert_rows) {
      lines.push(...wrap(`#${row.alert_id} ${row.display_band} stored ${row.severity} ${row.status} ${row.username} ${row.source_ip} failures ${row.failure_count} ${row.created_at}`));
    }
    lines.push('');
  }
  if (dataset === 'summary' || dataset === 'incidents') {
    lines.push('Incidents');
    if (!report.incidents.length) lines.push('None in this window.');
    for (const row of report.incidents) lines.push(...wrap(`#${row.incident_id} ${row.severity} ${row.status} ${row.title} ${row.source_ip || 'no IP'} ${row.created_at}`));
    lines.push('');
  }
  if (dataset === 'logins') {
    lines.push('Login activity');
    if (!report.logins.length) lines.push('None in this window.');
    const shown = report.logins.slice(0, 300);
    if (!shown.length) lines.push('None in this window.');
    for (const row of shown) lines.push(`${row.event_time}  ${row.outcome}  ${row.username}  ${row.source_ip}  ${row.event_source}`);
    if (report.events.total > shown.length) lines.push('The PDF lists at most 300 login rows. Download the events CSV for the larger export.');
  }
  return lines;
}

const csv = express.Router();
csv.use(requireAdmin);
csv.get('/', (req, res) => {
  const days = boundedDays(req.query.days);
  const dataset = ['events', 'alerts', 'incidents', 'threats', 'summary'].includes(req.query.dataset) ? req.query.dataset : 'events';
  if (dataset === 'events') {
    const rows = db.prepare('SELECT event_time,username,source_ip,outcome,event_source source FROM login_events WHERE event_time>=? ORDER BY event_time DESC LIMIT 10000').all(sinceDays(days));
    sendCsv(res, `bluewatch-events-${days}-days.csv`, ['event_time_utc', 'username', 'source_ip', 'outcome', 'source'], rows.map((row) => [row.event_time, row.username, row.source_ip, row.outcome, row.source]));
    return;
  }
  const report = collectReport(days);
  if (dataset === 'alerts' || dataset === 'threats') {
    sendCsv(res, `bluewatch-${dataset}-${days}-days.csv`,
      ['alert_id', 'created_at_utc', 'display_band', 'stored_severity', 'status', 'username', 'source_ip', 'failure_count', 'first_seen_utc', 'last_seen_utc', 'resolution_note'],
      report.alert_rows.map((row) => [row.alert_id, row.created_at, row.display_band, row.severity, row.status, row.username, row.source_ip, row.failure_count, row.first_seen_utc, row.last_seen_utc, row.resolution_note]));
    return;
  }
  if (dataset === 'incidents') {
    sendCsv(res, `bluewatch-incidents-${days}-days.csv`,
      ['incident_id', 'created_at_utc', 'severity', 'status', 'title', 'source_ip', 'updated_at_utc', 'resolution_note'],
      report.incidents.map((row) => [row.incident_id, row.created_at, row.severity, row.status, row.title, row.source_ip, row.updated_at, row.resolution_note]));
    return;
  }
  if (dataset === 'summary') {
    sendCsv(res, `bluewatch-summary-${days}-days.csv`,
      ['metric', 'value', 'window_days', 'generated_at_utc'],
      [
        ['total_events', report.events.total, days, report.generated_at],
        ['failed_logins', report.events.failures, days, report.generated_at],
        ['successful_logins', report.events.successes, days, report.generated_at],
        ['critical_band_alerts', report.display_bands.critical, days, report.generated_at],
        ['high_band_alerts', report.display_bands.high, days, report.generated_at],
        ['medium_band_alerts', report.display_bands.medium, days, report.generated_at],
        ['low_band_alerts', report.display_bands.low, days, report.generated_at],
        ['total_incidents', report.incidents.length, days, report.generated_at]
      ]);
    return;
  }
});

const pdf = express.Router();
pdf.use(requireAdmin);
pdf.get('/', (req, res) => {
  const days = boundedDays(req.query.days);
  const dataset = ['summary', 'threats', 'incidents', 'logins'].includes(req.query.dataset) ? req.query.dataset : 'summary';
  const body = buildPdf(reportLines(dataset, collectReport(days)));
  res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="bluewatch-${dataset}-${days}-days.pdf"`, 'Cache-Control': 'no-store' });
  res.send(body);
});

module.exports = csv;
module.exports.pdf = pdf;
