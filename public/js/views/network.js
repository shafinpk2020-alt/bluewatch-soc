import { get } from '../api.js';
import { $, html, mount, wire, head, panel, kpi, table, options, PERIODS, num, bytes, pivot, empty, originTag, words } from '../ui.js';
import { lineChart, barList, legend } from '../charts.js';
import { origin, eventRows, EVENT_HEADERS, showEvent } from './shared.js';

let hours = 24;
const SERVICES = { 22: 'SSH', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 123: 'NTP', 443: 'HTTPS', 445: 'SMB', 1433: 'SQL Server', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 8080: 'HTTP' };
export default async function network(root) {
  async function draw() {
    const [d, recent] = await Promise.all([get('/api/soc/network', { hours, origin: origin() }), get('/api/soc/events', { q: 'category:network', hours, limit: 25, origin: origin() })]);
    const s = d.summary, talkers = (list) => table(['Address', '#Connections', '#Denied', '#Bytes sent', 'Origin'], list.map((r) => [pivot('ip', r.value), num(r.events), num(r.denied), bytes(r.bytes), originTag(r.data_origin)]), 'No addresses in this period.');
    mount(root, [head('Network Activity', 'Connections reported by firewalls, Zeek, Suricata and flow logs. BlueWatch reads logs and does not capture traffic itself.', html`<select data-change="hours" aria-label="Period">${options(PERIODS, hours)}</select>`),
      html`<div class="kpis">${kpi('Connections', num(s.total), 'Recorded in this period')}${kpi('Denied', num(s.denied), s.total ? `${Math.round((s.denied / s.total) * 100)}% of connections` : 'None')}${kpi('IDS alerts', num(s.ids_alerts), 'Reported by a sensor')}${kpi('Data sent', bytes(s.bytes), 'Where the log has byte counts')}${kpi('Sources', num(s.sources), 'Distinct addresses')}${kpi('Destinations', num(s.destinations), 'Distinct addresses')}</div>`,
      s.total === 0 ? html`<section class="panel">${empty('No network records in this period', 'Send firewall, Zeek or Suricata logs from System Administration, Log sources.')}</section>` : [
        panel('Connections over time', html`<div class="chart" id="flow"></div>`, { actions: html`<div class="legend" id="flowLegend"></div>` }),
        html`<div class="grid-2">${panel('Top sources by data sent', talkers(d.sources), { flush: true })}${panel('Top destinations by data received', talkers(d.destinations), { flush: true })}</div>`,
        html`<div class="grid-2 even">${panel('Destination ports', html`<div id="ports"></div>`)}${panel('Protocols', html`<div id="protocols"></div>`)}</div>`,
        panel('Recent network events', table(EVENT_HEADERS, eventRows(recent.events)), { flush: true, actions: html`<a class="btn btn-sm" href="#/events?q=category:network&hours=${hours}">All network events</a>` })]]);
    if (!s.total) return;
    const day = d.timeline.unit === 'day', pts = d.timeline.points, series = [{ label: 'All connections', cls: 'c1', values: pts.map((p) => p.total) }, { label: 'Denied', cls: 'c2', values: pts.map((p) => p.failures) }];
    legend($(root, '#flowLegend'), series);
    lineChart($(root, '#flow'), { labels: pts.map((p) => (day ? p.bucket.slice(5) : `${p.bucket.slice(11)}:00`)), titles: pts.map((p) => `${p.bucket}${day ? '' : ':00'} UTC`), series });
    barList($(root, '#ports'), d.ports.slice(0, 8).map((p) => ({ label: `${p.value}${SERVICES[p.value] ? ` ${SERVICES[p.value]}` : ''}`, value: p.events, href: `#/events?q=${encodeURIComponent(`category:network dst_port:${p.value}`)}&hours=${hours}` })));
    barList($(root, '#protocols'), d.protocols.map((p) => ({ label: words(p.value).toUpperCase(), value: p.events })));
  }
  wire(root, { hours: (el) => { hours = Number(el.value); return draw(); }, event: (el) => showEvent(el.dataset.id) });
  await draw();
  return draw;
}
