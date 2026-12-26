import { get, postJson } from '../api.js';
import { can } from '../store.js';
import { $, html, mount, wire, head, panel, kpi, sev, status, originTag, risk, ago, num, bytes, table, empty, pivot, tag, words, toast, options, PERIODS } from '../ui.js';
import { lineChart, columnChart, barList, worldMap, legend, countryName } from '../charts.js';
import { origin, alertLink, eventRows, EVENT_HEADERS, showEvent } from './shared.js';
import { navigate } from '../router.js';

let hours = 24;
const firstRun = (scope) => empty(scope ? `No ${scope} data yet` : 'No events yet', 'BlueWatch shows what your log sources send. Upload a log file, install the agent, or load the demonstration dataset, which is always marked as simulated.',
  html`<div class="actions">${can('log.ingest') && html`<a class="btn btn-primary" href="#/admin/sources">Add a log source</a>`}${can('demo.manage') && html`<button class="btn" type="button" data-act="demo">Load demonstration data</button>`}</div>`);

export default async function dashboard(root) {
  wire(root, {
    hours: (el) => { hours = Number(el.value); return draw(); },
    event: (el) => showEvent(el.dataset.id),
    demo: async () => { toast((await postJson('/api/soc/admin/demo', { action: 'load' })).message); navigate('#/dashboard'); }
  });
  async function draw() {
    const [d, health] = await Promise.all([get('/api/soc/summary', { hours, origin: origin() }), get('/api/health').catch(() => ({ status: 'degraded' }))]);
    const { events: e, alerts: a, incidents: i, endpoints: p, geography: g } = d;
    const top = head('SOC Command Center', html`Last event ${ago(e.last_event)}, last received ${ago(e.last_ingest)}. Times are UTC.`, html`<select data-change="hours" aria-label="Period">${options(PERIODS, hours)}</select>`);
    if (!e.all_time) { mount(root, [top, html`<section class="panel">${firstRun(origin())}</section>`]); return; }
    const hidden = PERIODS.find(([v]) => Number(v) === hours)[1].toLowerCase();
    mount(root, [top,
      html`<div class="kpis">
        ${kpi('Open alerts', num(a.open), `${num(a.severity.critical)} critical, ${num(a.severity.high)} high`, { href: '#/alerts', tone: a.severity.critical ? 'is-bad' : '' })}
        ${kpi('Active incidents', num(i.active), `${num(i.p1)} at priority 1`, { href: '#/incidents' })}
        ${kpi('Open investigations', num(i.investigating), 'Investigation to remediation', { href: '#/incidents' })}
        ${kpi('New detections', num(a.detected), hidden, { href: '#/alerts?sort=time' })}
        ${kpi('Security events', num(e.total), `${num(e.collected)} collected, ${num(e.simulated)} simulated`, { href: `#/events?hours=${hours}` })}
        ${kpi('Failed sign-ins', num(e.failed_auth), hidden, { href: `#/events?q=${encodeURIComponent('category:authentication outcome:failure')}&hours=${hours}` })}
        ${kpi('Network connections', num(e.network), `${num(e.network_denied)} denied, ${bytes(e.bytes_out)} sent`, { href: '#/network' })}
        ${kpi('Endpoints online', p.online + p.offline ? `${p.online} of ${p.online + p.offline}` : 'No agents', `${num(p.no_agent)} seen only in logs`, { href: '#/endpoints', tone: p.online + p.offline ? '' : 'is-text' })}</div>`,
      html`<div class="grid-main even">
        ${panel('Events over time', html`<div class="chart" id="timeline"></div><h3>Alerts by time of last activity</h3><div class="chart" id="alertBars"></div>`, { note: d.timeline.unit === 'day' ? 'Per day' : 'Per hour', actions: html`<div class="legend" id="timelineLegend"></div>` })}
        ${panel('Open alerts by severity', html`<div id="severity"></div>`, { note: 'All open alerts, any age' })}</div>`,
      html`<div class="grid-main">
        ${panel('Latest alerts', table(['Severity', 'Alert', 'Target', 'Risk', 'Detected', 'Origin'], d.recent_alerts.map((x) => [sev(x.severity), alertLink(x), html`<span class="nowrap">${x.target_asset || '—'}</span><small class="mono nowrap">${x.src_ip}</small>`, risk(x.risk_score), html`<span class="nowrap">${ago(x.detected_at)}</span>`, originTag(x.data_origin)]), empty('No open alerts', 'Detection rules run on every event that arrives.')), { flush: true, note: 'Heuristic detections. Each one needs an analyst to confirm it.', actions: html`<a class="btn btn-sm" href="#/alerts">All alerts</a>` })}
        ${panel('Suspicious addresses', d.suspicious_ips.length ? html`<ul class="rows">${d.suspicious_ips.map((s) => html`<li><span>${pivot('ip', s.src_ip)}<small>${s.country ? `${countryName(s.country)}, ` : ''}${num(s.failures)} of ${num(s.events)} events failed or denied</small></span><span class="actions">${s.is_ioc ? tag('IOC', 'tone-bad') : ''}<a class="nowrap" href="#/alerts?q=${encodeURIComponent(s.src_ip)}">${s.open_alerts} alert${s.open_alerts === 1 ? '' : 's'}</a></span></li>`)}</ul>` : empty('None in this period'), { note: 'Sources with an open alert or a matching indicator' })}</div>`,
      html`<div class="grid-main even">
        ${panel('Where activity comes from', html`<div class="map" id="map"></div>${g.located ? '' : html`<p class="muted">No event in this period has a country. ${g.geoip.configured ? '' : 'Set GEOIP_CSV or use reputation lookups to locate public addresses.'}</p>`}`, { note: g.countries.some((c) => c.simulated) ? 'Circle size shows events. Countries for simulated addresses are invented for the demonstration.' : 'Circle size shows events' })}
        ${panel('Top countries', html`<div id="countries"></div>`, {})}</div>`,
      html`<div class="grid-3 even">
        ${panel('Detections by rule', html`<div id="rules"></div>`, { note: `Alerts raised, ${hidden}`, actions: html`<a class="btn btn-sm" href="#/threats">Rules</a>` })}
        ${panel('Events by category', html`<div id="categories"></div>`, { note: words(hidden) })}
        ${panel('System health', html`<ul class="rows"><li><span>API and database</span>${health.status === 'ok' ? tag('Operational', 'tone-good') : tag('Degraded', 'tone-bad')}</li><li><span>Last event received</span><span>${ago(e.last_ingest)}</span></li><li><span>Stored events</span><span>${num(e.all_time)}</span></li><li><span>Endpoints online</span><span>${p.online}</span></li><li><span>Endpoints offline</span><span>${p.offline}</span></li><li><span>Endpoints at high risk</span><span>${p.at_risk}</span></li></ul>`, { actions: html`<a class="btn btn-sm" href="#/admin/health">Details</a>` })}</div>`,
      panel('Live event feed', table(EVENT_HEADERS, eventRows(d.recent_events), 'No events.'), { flush: true, note: 'Newest received first', actions: html`<a class="btn btn-sm" href="#/events">All events</a>` })
    ]);
    const label = (b) => (d.timeline.unit === 'day' ? b.slice(5) : `${b.slice(11)}:00`), pts = d.timeline.points, labels = pts.map((x) => label(x.bucket)), titles = pts.map((x) => `${x.bucket}${d.timeline.unit === 'day' ? '' : ':00'} UTC`);
    const series = [{ label: 'All events', cls: 'c1', values: pts.map((x) => x.total) }, { label: 'Failed or denied', cls: 'c2', values: pts.map((x) => x.failures) }];
    legend($(root, '#timelineLegend'), series);
    lineChart($(root, '#timeline'), { labels, titles, series });
    columnChart($(root, '#alertBars'), { labels, titles, values: pts.map((x) => x.alerts), label: 'Alerts', cls: 'c3' });
    barList($(root, '#severity'), ['critical', 'high', 'medium', 'low'].map((s) => ({ label: words(s), value: a.severity[s], sev: s, href: `#/alerts?severity=${s}` })));
    barList($(root, '#countries'), g.countries.slice(0, 7).map((c) => ({ label: countryName(c.country), value: c.events, href: `#/events?q=country:${c.country}&hours=${hours}` })), 'No located events.');
    barList($(root, '#rules'), d.top_rules.slice(0, 6).map((r) => ({ label: r.name, value: r.alerts, href: `#/alerts?rule=${r.rule_id}` })), 'No detections in this period.');
    barList($(root, '#categories'), d.categories.map((c) => ({ label: words(c.category), value: c.events, href: `#/events?q=category:${c.category}&hours=${hours}` })));
    worldMap($(root, '#map'), g.countries);
  }
  await draw();
  return draw;
}
