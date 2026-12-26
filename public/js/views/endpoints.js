import { get, patchJson } from '../api.js';
import { can } from '../store.js';
import { html, mount, wire, head, panel, kpi, table, openDrawer, options, toast, empty, sev, status, risk, when, ago, originTag, kv, num, pivot, SEV, notice, loading } from '../ui.js';
import { origin, eventRows, EVENT_HEADERS, showEvent } from './shared.js';

const state = (e) => (e.status === 'no_agent' ? html`<span class="tag" title="Seen in logs. No agent reports its status.">No agent</span>` : status(e.status));
const uptime = (s) => (s >= 86400 ? `${Math.floor(s / 86400)} d` : `${Math.floor(s / 3600)} h`);
export default async function endpoints(root, { id }) {
  async function draw() {
    const d = await get('/api/soc/endpoints', { origin: origin() }), list = d.endpoints, count = (s) => list.filter((e) => e.status === s).length;
    mount(root, [head('Endpoint Monitoring', `Online and offline come only from agent heartbeats. An agent is online if it reported in the last ${d.online_minutes} minutes.`, can('key.manage') && html`<a class="btn btn-primary" href="#/admin/sources">Connect an agent</a>`),
      html`<div class="kpis">${kpi('Online', num(count('online')), 'Reporting now')}${kpi('Offline', num(count('offline')), 'Agent stopped reporting', { tone: count('offline') ? 'is-bad' : '' })}${kpi('No agent', num(count('no_agent')), 'Seen only in logs')}${kpi('High risk', num(list.filter((e) => e.risk.score >= 65).length), 'Risk score 65 or more')}</div>`,
      panel('Endpoints', table(['Host', 'Status', 'Risk', '#Open alerts', '#Events, 24 h', 'Last event', 'Agent', 'Criticality', 'Origin'], list.map((e) => [html`<a class="title-cell" href="#" data-act="open" data-id="${e.endpoint_id}">${e.hostname}</a><small>${[e.os, e.ip_address].filter(Boolean).join(', ')}</small>`, state(e), risk(e.risk.score), num(e.risk.open_alerts), num(e.events_24h), html`<span class="nowrap">${ago(e.last_event_at)}</span>`, e.last_heartbeat ? html`${ago(e.last_heartbeat)}<small>${e.metrics?.memory_used_percent !== undefined ? `Memory ${e.metrics.memory_used_percent}%` : ''}${e.metrics?.disk_used_percent !== undefined ? `, disk ${e.metrics.disk_used_percent}%` : ''}</small>` : html`<span class="muted">None</span>`, can('endpoint.manage') ? html`<select data-change="criticality" data-id="${e.endpoint_id}" aria-label="Criticality of ${e.hostname}">${options(SEV, e.criticality)}</select>` : sev(e.criticality), originTag(e.data_origin)]), empty('No endpoints yet', 'Hosts appear when a log names them or an agent connects.')), { flush: true })]);
  }
  async function open(endpointId) {
    const body = openDrawer({ title: 'Endpoint', body: loading() }).querySelector('.drawer-body');
    try {
      const { endpoint: e, alerts, events } = await get(`/api/soc/endpoints/${endpointId}`), m = e.metrics || {};
      wire(body, { event: (el) => showEvent(el.dataset.id) });
      mount(body, html`<h1>${e.hostname}</h1>${e.status === 'no_agent' && notice('No agent is installed, so its live status is unknown. Everything here comes from logs.')}
        ${kv([['Status', state(e)], ['Risk', risk(e.risk.score)], ['Criticality', sev(e.criticality)], ['Origin', originTag(e.data_origin)], ['Operating system', e.os], ['Address', e.ip_address && pivot('ip', e.ip_address)], ['Agent version', e.agent_version], ['Last heartbeat (UTC)', when(e.last_heartbeat)], ['Last event (UTC)', when(e.last_event_at)], m.uptime_seconds !== undefined && ['Uptime', uptime(m.uptime_seconds)], m.load_percent !== undefined && ['Processor', `${m.load_percent}%`], m.memory_used_percent !== undefined && ['Memory', `${m.memory_used_percent}%`], m.disk_used_percent !== undefined && ['Disk', `${m.disk_used_percent}%`]])}
        <div class="actions"><a class="btn btn-sm" href="#/hunting?pivot=hostname&value=${encodeURIComponent(e.hostname)}">Correlate activity</a></div>
        <div><h3>Associated alerts</h3>${alerts.length ? html`<ul class="rows">${alerts.map((a) => html`<li><span><a href="#/alerts/${a.alert_id}">${a.title}</a><small>First activity ${when(a.first_seen)} UTC</small></span>${sev(a.severity)}</li>`)}</ul>` : html`<p class="muted">None.</p>`}</div>
        <div><h3>Endpoint timeline</h3>${table(EVENT_HEADERS.filter((h) => h !== 'Host'), eventRows(events, { host: false }), 'No events.')}</div>`);
    } catch (error) { mount(body, notice(error.message, 'tone-bad')); }
  }
  wire(root, { open: (el) => open(el.dataset.id), criticality: async (el) => { toast((await patchJson(`/api/soc/endpoints/${el.dataset.id}`, { criticality: el.value })).message); } });
  await draw();
  if (id) await open(id);
  return draw;
}
