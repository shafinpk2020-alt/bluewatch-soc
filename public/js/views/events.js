import { get, postJson } from '../api.js';
import { can } from '../store.js';
import { $, html, mount, wire, head, table, pager, select, field, options, openModal, toast, icon, empty, notice, PERIODS } from '../ui.js';
import { setParams } from '../router.js';
import { origin, eventRows, EVENT_HEADERS, showEvent } from './shared.js';

const CATEGORIES = ['authentication', 'network', 'web', 'process', 'file', 'account', 'privilege', 'malware', 'application', 'system'];
export default async function events(root, { id, params }) {
  const s = { q: params.q || '', category: params.category || '', outcome: params.outcome || '', severity: params.severity || '', hours: params.hours || '168', page: 1 };
  const query = () => [s.q && ((s.category || s.outcome || s.severity) ? `(${s.q})` : s.q), s.category && `category:${s.category}`, s.outcome && `outcome:${s.outcome}`, s.severity && `severity>=${s.severity}`].filter(Boolean).join(' AND ');
  mount(root, [head('Security Events', 'Every log source in one normalized format. Select an event to see the original record.', html`${can('event.simulate') && html`<button class="btn" type="button" data-act="simulate">Simulate sign-in</button>`}${can('log.ingest') && html`<a class="btn btn-primary" href="#/admin/sources">${icon('upload')}Add logs</a>`}`),
    html`<section class="panel"><form class="filters" data-form="search">
      <label class="field grow"><span>Search text or query</span><input class="query" name="q" value="${s.q}" maxlength="900" placeholder="src_ip:192.0.2.10 OR user:admin*"></label>
      ${select('category', 'Category', [['', 'Any'], ...CATEGORIES], s.category, 'filter')}${select('outcome', 'Outcome', [['', 'Any'], 'success', 'failure', 'allowed', 'denied', 'unknown'], s.outcome, 'filter')}
      ${select('severity', 'Severity at least', [['', 'Any'], 'low', 'medium', 'high', 'critical'], s.severity, 'filter')}${select('hours', 'Period', [...PERIODS, ['9600', 'All stored']], s.hours, 'filter')}
      <button class="btn btn-primary" type="submit">Search</button><button class="btn" type="button" data-act="hunt">Open in hunting</button></form><div id="results"></div></section>`]);
  async function load() {
    const out = $(root, '#results');
    try {
      const d = await get('/api/soc/events', { q: query(), hours: s.hours, page: s.page, origin: origin() });
      mount(out, [table(EVENT_HEADERS, eventRows(d.events), empty('No matching events', 'Try a longer period or fewer filters.')), pager(d, 'event')]);
    } catch (error) { mount(out, html`<div class="panel-body">${notice(error.message, 'tone-bad')}</div>`); }
  }
  const apply = () => { Object.assign(s, Object.fromEntries(new FormData($(root, 'form'))), { page: 1 }); s.q = s.q.trim(); setParams('events', { q: s.q, category: s.category, outcome: s.outcome, severity: s.severity, hours: s.hours }); return load(); };
  wire(root, {
    search: apply, filter: apply, page: (el) => { s.page = Number(el.dataset.page); return load(); }, event: (el) => showEvent(el.dataset.id),
    hunt: () => { apply(); location.hash = `#/hunting?q=${encodeURIComponent(query())}&hours=${s.hours}`; },
    simulate: () => openModal({
      title: 'Simulate a sign-in', confirm: 'Record event', note: 'Records a username, address and outcome marked as simulated. There is no password field.',
      body: html`${field('username', 'Username', { required: true, maxlength: 64 })}<div class="fields">${field('source_ip', 'Source address', { value: '192.0.2.25', required: true, maxlength: 45 })}<label class="field"><span>Outcome</span><select name="outcome">${options(['failure', 'success'])}</select></label></div>`,
      onSubmit: async (values) => { toast((await postJson('/api/events', values)).message); await load(); }
    })
  });
  await load();
  if (id) showEvent(id);
  return () => (s.page === 1 ? load() : null);
}
