import { get, postJson, deleteJson } from '../api.js';
import { can, getUser } from '../store.js';
import { $, html, mount, wire, head, panel, table, tabs, select, field, openModal, toast, words, empty, sev, status, when, ago, num, notice, pivot, PERIODS } from '../ui.js';
import { setParams } from '../router.js';
import { origin, eventRows, EVENT_HEADERS, showEvent } from './shared.js';

const EXAMPLES = ['category:authentication outcome:failure', 'command_line:*-enc* OR command_line:*downloadstring*', 'category:network dst_port>=1024 AND NOT dst_ip:10.*', 'severity>=high AND NOT category:authentication', 'username:admin* AND (outcome:failure OR outcome:denied)'];
const TYPES = [['ip', 'Address'], ['username', 'User'], ['hostname', 'Host'], ['file_hash', 'File hash'], ['domain', 'Domain']];
const LEADS = { command_line: null, src_ip: 'ip', username: 'username' };
const PERIOD = [...PERIODS, ['9600', 'All stored']];

export default async function hunting(root, { id, params }) {
  const tab = params.pivot ? 'correlate' : id || 'query';
  const top = [head('Threat Hunting', 'Search stored events for activity that no rule has flagged.'), tabs([['#/hunting', 'Query'], ['#/hunting/correlate', 'Correlate'], ['#/hunting/leads', 'Leads']], { query: '#/hunting', correlate: '#/hunting/correlate', leads: '#/hunting/leads' }[tab] || '#/hunting')];
  if (tab === 'correlate') return correlate(root, top, params);
  if (tab === 'leads') return leads(root, top);
  const { fields, groupable } = await get('/api/soc/hunt/fields');
  const state = { q: params.q || '', hours: params.hours || '168', group: params.group || '' };
  mount(root, [...top, html`<section class="panel"><form class="filters" data-form="run"><label class="field grow"><span>Query</span><input class="query" name="q" value="${state.q}" maxlength="1000" placeholder="${EXAMPLES[0]}" autocomplete="off" spellcheck="false"></label>
      ${select('hours', 'Period', PERIOD, state.hours)}${select('group', 'Group by', [['', 'Do not group'], ...groupable], state.group)}<button class="btn btn-primary" type="submit">Run query</button>${can('hunt.save') && html`<button class="btn" type="button" data-act="save">Save query</button>`}</form>
      <div class="panel-body"><details><summary>Fields and syntax</summary><div class="stack"><p>Write <code>field:value</code>, and combine with <code>AND</code>, <code>OR</code>, <code>NOT</code> and brackets. <code>*</code> matches any text, <code>!=</code> excludes, and numbers and severity accept <code>&gt;=</code> and <code>&lt;=</code>. Text without a field searches the message, address, user and host.</p><p class="mono muted">${fields.join(', ')}</p><ul class="rows">${EXAMPLES.map((x) => html`<li><code>${x}</code><button class="btn btn-sm" type="button" data-act="use" data-q="${x}">Use</button></li>`)}</ul></div></details></div></section>
    <div id="results"></div><div class="grid-2" id="library"></div>`]);
  async function library() {
    const d = await get('/api/soc/hunt/saved');
    mount($(root, '#library'), [
      panel('Saved queries', d.queries.length ? html`<ul class="rows">${d.queries.map((q) => html`<li><span><strong>${q.name}</strong><small class="mono">${q.query}</small>${q.description && html`<small>${q.description}</small>`}</span><span class="actions"><button class="btn btn-sm" type="button" data-act="use" data-q="${q.query}" data-hours="${q.hours}">Run</button>${can('hunt.save') && q.admin_id === getUser().admin_id && html`<button class="btn btn-sm" type="button" data-act="remove" data-id="${q.query_id}" aria-label="Delete ${q.name}">Delete</button>`}</span></li>`)}</ul>` : html`<p class="muted">No saved queries.</p>`),
      panel('Recent hunts', d.history.length ? html`<ul class="rows">${d.history.slice(0, 12).map((h) => html`<li><span><span class="mono">${h.query}</span><small>${h.username ? `${h.username}, ` : ''}${ago(h.created_at)}: ${num(h.results)} result${h.results === 1 ? '' : 's'} in ${h.duration_ms} ms</small></span><button class="btn btn-sm" type="button" data-act="use" data-q="${h.query}" data-hours="${h.hours}">Run</button></li>`)}</ul>` : html`<p class="muted">Queries you run appear here.</p>`)]);
  }
  async function run() {
    const form = $(root, 'form'), v = Object.fromEntries(new FormData(form)), out = $(root, '#results');
    Object.assign(state, { q: v.q.trim(), hours: v.hours, group: v.group });
    setParams('hunting', state);
    try {
      const d = await postJson('/api/soc/hunt/search', { query: state.q, hours: Number(state.hours), group_by: state.group || undefined, origin: origin() });
      mount(out, html`<div class="stack">${d.groups && panel(`Grouped by ${words(d.group_by).toLowerCase()}`, table([words(d.group_by), '#Events', '#Failed or denied', 'First seen (UTC)', 'Last seen (UTC)', ''], d.groups.map((g) => [html`<span class="mono">${g.value}</span>`, num(g.events), num(g.failures), when(g.first_seen), when(g.last_seen), g.value !== '(none)' ? html`<button class="btn btn-sm" type="button" data-act="narrow" data-field="${d.group_by}" data-value="${g.value}">Narrow</button>` : ''])), { flush: true })}
        ${panel('Results', table(EVENT_HEADERS, eventRows(d.events), empty('No matching events', 'Try a longer period or a broader query.')), { flush: true, note: `${num(d.total)} event${d.total === 1 ? '' : 's'} in ${d.duration_ms} ms${d.total > d.shown ? `, newest ${d.shown} shown` : ''}` })}</div>`);
      await library();
    } catch (error) { mount(out, notice(error.message, 'tone-bad')); }
  }
  const set = (q, h) => { const f = $(root, 'form'); f.elements.q.value = q; if (h && [...f.elements.hours.options].some((o) => o.value === String(h))) f.elements.hours.value = h; scrollTo(0, 0); return run(); };
  wire(root, {
    run, use: (el) => set(el.dataset.q, el.dataset.hours), event: (el) => showEvent(el.dataset.id),
    narrow: (el) => { const clause = `${el.dataset.field}:"${el.dataset.value.replace(/["\\]/g, '')}"`; $(root, 'form').elements.group.value = ''; return set(state.q ? `(${state.q}) AND ${clause}` : clause); },
    remove: async (el) => { await deleteJson(`/api/soc/hunt/saved/${el.dataset.id}`); toast('Query deleted.'); await library(); },
    save: () => { const f = $(root, 'form'); openModal({ title: 'Save query', confirm: 'Save query', body: html`${field('name', 'Name', { required: true, minlength: 3, maxlength: 80 })}${field('query', 'Query', { value: f.elements.q.value, required: true, maxlength: 1000 })}${field('description', 'What it looks for (optional)', { maxlength: 300 })}`, onSubmit: async (v) => { await postJson('/api/soc/hunt/saved', { ...v, hours: Number(f.elements.hours.value) }); toast('Query saved.'); await library(); } }); }
  });
  await library();
  if (state.q) await run();
}

async function correlate(root, top, params) {
  const s = { pivot: params.pivot || 'ip', value: params.value || '', hours: params.hours || '720' };
  mount(root, [...top, html`<section class="panel"><form class="filters" data-form="go">${select('pivot', 'Entity', TYPES, s.pivot)}<label class="field grow"><span>Value</span><input class="query" name="value" value="${s.value}" required maxlength="253" placeholder="192.0.2.10"></label>${select('hours', 'Period', PERIOD, s.hours)}<button class="btn btn-primary" type="submit">Correlate</button></form></section><div id="results"></div>`]);
  wire(root, { event: (el) => showEvent(el.dataset.id), go: (v) => { location.hash = `#/hunting?${new URLSearchParams({ pivot: v.pivot, value: v.value.trim(), hours: v.hours })}`; } });
  const out = $(root, '#results');
  if (!s.value) { mount(out, html`<section class="panel">${empty('Pick an entity', 'See every user, host and address connected to it, its alerts and incidents, and one timeline.')}</section>`); return; }
  try {
    const d = await get('/api/soc/hunt/pivot', { type: s.pivot, value: s.value, hours: s.hours, origin: origin() });
    const related = [['src_ip', 'Source addresses', 'ip'], ['dst_ip', 'Destination addresses', 'ip'], ['username', 'Users', 'username'], ['hostname', 'Hosts', 'hostname']];
    mount(out, html`<div class="stack">
      ${d.ioc && notice(html`${d.value} is a known indicator: ${words(d.ioc.threat_type)}, source ${d.ioc.source}, confidence ${d.ioc.confidence}%.`, d.ioc.active ? 'tone-bad' : '')}
      <div class="grid-2 even">${related.map(([key, title, type]) => panel(title, d.entities[key].length ? html`<ul class="rows">${d.entities[key].map((e) => html`<li>${pivot(type, e.value)}<span class="muted">${num(e.events)} event${e.events === 1 ? '' : 's'}</span></li>`)}</ul>` : html`<p class="muted">None.</p>`))}</div>
      <div class="grid-2 even">${panel('Alerts', d.alerts.length ? html`<ul class="rows">${d.alerts.map((a) => html`<li><span><a href="#/alerts/${a.alert_id}">${a.title}</a><small>First activity ${when(a.first_seen)} UTC</small></span>${sev(a.severity)}</li>`)}</ul>` : html`<p class="muted">No alert contains these events.</p>`)}${panel('Incidents', d.incidents.length ? html`<ul class="rows">${d.incidents.map((i) => html`<li><a href="#/incidents/${i.incident_id}">#${i.incident_id} ${i.title}</a>${status(i.stage)}</li>`)}</ul>` : html`<p class="muted">None.</p>`)}</div>
      ${panel('Timeline', table(EVENT_HEADERS, eventRows(d.timeline), 'No events in this period.'), { flush: true, note: `${num(d.total)} events${d.total > d.timeline.length ? `, newest ${d.timeline.length} shown` : ''}` })}</div>`);
  } catch (error) { mount(out, notice(error.message, 'tone-bad')); }
}
async function leads(root, top) {
  const d = await get('/api/soc/hunt/discover', { hours: 168, origin: origin() });
  mount(root, [...top, notice('Leads are statistics, not detections. Rare or unusual activity is often legitimate.'), html`<div class="grid-2">${d.leads.map((l) => panel(l.title, l.rows.length ? html`<ul class="rows">${l.rows.map((r) => html`<li><span>${LEADS[l.field] ? pivot(LEADS[l.field], r.value) : html`<a class="mono" href="#/hunting?q=${encodeURIComponent(`${l.field}:"${r.value.replace(/["\\]/g, '*')}"`)}">${r.value}</a>`}<small>${r.context}</small></span><span class="muted nowrap">${num(r.events)} event${r.events === 1 ? '' : 's'}</span></li>`)}</ul>` : html`<p class="muted">Nothing found.</p>`, { note: `${l.why} Last 7 days.` }))}</div>`]);
}
