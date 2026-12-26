// Pieces used by more than one page.
import { get, postJson, patchJson } from '../api.js';
import { can, getOrigin } from '../store.js';
import { html, sev, status, when, mono, pivot, outcome, originTag, kv, openDrawer, openModal, toast, mount, words, table, loading, field, area, select, SEV, bytes, notice } from '../ui.js';

export const origin = () => getOrigin();
export const alertLink = (a) => html`<a class="title-cell" href="#/alerts/${a.alert_id}">${a.title}</a><small>${a.alert_uid} · ${a.rule_id}</small>`;
export const eventRows = (events, { host = true } = {}) => events.map((e) => [when(e.event_time), sev(e.severity), html`<a class="title-cell" href="#" data-act="event" data-id="${e.event_id}">${words(e.action)}</a><small class="clip" title="${e.message}">${e.message}</small>`, outcome(e.outcome), pivot('ip', e.src_ip), pivot('username', e.username), ...(host ? [pivot('hostname', e.hostname)] : []), originTag(e.data_origin)]);
export const EVENT_HEADERS = ['Time (UTC)', 'Severity', 'Event', 'Outcome', 'Source', 'User', 'Host', 'Origin'];

export async function showEvent(id) {
  const drawer = openDrawer({ title: 'Event detail', note: '', body: loading() });
  const body = drawer.querySelector('.drawer-body');
  try {
    const { event: e, alerts, nearby } = await get(`/api/soc/events/${id}`);
    const endpoint = (ip, port) => (ip ? html`${pivot('ip', ip)}${port ? `:${port}` : ''}` : null);
    const fields = [['Time (UTC)', when(e.event_time)], ['Received (UTC)', when(e.ingested_at)], ['Source', words(e.source_type)], ['Category', words(e.category)], ['Action', words(e.action)], ['Outcome', outcome(e.outcome)], ['Severity', sev(e.severity)], ['Origin', originTag(e.data_origin)],
      ['User', e.username && pivot('username', e.username)], ['Host', e.hostname && pivot('hostname', e.hostname)], ['Source address', endpoint(e.src_ip, e.src_port)], ['Destination', endpoint(e.dst_ip, e.dst_port)], ['Protocol', e.protocol], ['Country', e.country], ['Event code', e.event_code], ['Domain', e.domain && pivot('domain', e.domain)], ['Process', e.process_name], ['Parent process', e.parent_process], ['File', e.file_path], ['File hash', e.file_hash && pivot('file_hash', e.file_hash)], ['HTTP', e.http_status && `${e.http_method || ''} ${e.http_status}`], ['Bytes sent', e.bytes_out && bytes(e.bytes_out)], ['User agent', e.user_agent]];
    mount(body, html`
      <p class="strong">${e.message}</p>
      ${can('incident.create') && html`<div class="actions"><button class="btn btn-sm btn-primary" data-act="incident" type="button">Open incident</button></div>`}
      ${kv(fields.filter(([, value]) => value !== null && value !== undefined && value !== ''))}
      ${e.command_line && html`<div><h3>Command line</h3><pre>${e.command_line}</pre></div>`}${e.url && html`<div><h3>URL</h3><pre>${e.url}</pre></div>`}
      ${e.raw && html`<div><h3>Original record</h3><pre>${e.raw}</pre></div>`}
      <div><h3>Alerts that use this event</h3>${alerts.length ? html`<ul class="rows">${alerts.map((a) => html`<li><a href="#/alerts/${a.alert_id}">${a.title}</a>${status(a.status)}</li>`)}</ul>` : html`<p class="muted">None.</p>`}</div>
      <div><h3>Same source or host, 30 minutes either side</h3>${table(['Time (UTC)', 'Event', 'Outcome', 'User'], nearby.map((n) => [when(n.event_time), html`<span class="clip" title="${n.message}">${n.message}</span>`, outcome(n.outcome), mono(n.username)]), 'No other events.')}</div>
      <p class="muted mono">${e.event_uid}</p>`);
    body.addEventListener('click', (ev) => { if (ev.target.closest('[data-act="incident"]')) newIncident({ title: `${words(e.action)}${e.username ? ` by ${e.username}` : ''}${e.hostname ? ` on ${e.hostname}` : ''}`.slice(0, 140), severity: e.severity === 'info' ? 'low' : e.severity, source_ip: e.src_ip || '', description: `Opened from event ${e.event_uid}: ${e.message}`.slice(0, 1900), event: e }); });
  } catch (error) { mount(body, notice(error.message, 'tone-bad')); }
}
const cleanTitle = (t) => t.replace(/[^\p{L}\p{N} .,:'()#@/_-]/gu, ' ').replace(/\s+/g, ' ').trim();
export function newIncident({ title = '', severity = 'medium', source_ip = '', description = '', alertIds = [], event = null } = {}) {
  openModal({
    title: 'Open incident', confirm: 'Open incident', note: alertIds.length ? 'The alert is linked to the new incident.' : event && can('incident.manage') ? 'The event is copied into the incident as evidence.' : '',
    body: html`${field('title', 'Title', { value: cleanTitle(title), required: true, minlength: 4, maxlength: 140 })}<div class="fields">${select('severity', 'Severity', SEV, severity)}${field('source_ip', 'Source address (optional)', { value: source_ip, maxlength: 45 })}</div>${area('description', 'What is known so far', description, 'rows="4" maxlength="2000"')}`,
    onSubmit: async (values) => {
      const r = await postJson('/api/incidents', { ...values, detection_alert_ids: alertIds });
      if (event && can('incident.manage')) await postJson(`/api/incidents/${r.incident_id}/evidence`, { kind: 'event', reference: String(event.event_id), description: 'Event the incident was opened from' });
      toast(`Incident #${r.incident_id} opened.`); location.hash = `#/incidents/${r.incident_id}`;
    }
  });
}
export const updateAlert = async (id, change) => { const r = await patchJson(`/api/soc/alerts/${id}`, change); toast(r.message); };
