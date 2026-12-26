import { get, postJson } from '../api.js';
import { can, getUser } from '../store.js';
import { $, html, mount, wire, head, panel, table, pager, select, options, openModal, toast, words, icon, empty, sev, status, risk, when, ago, originTag, pivot, kv, notice, num, area, SEV } from '../ui.js';
import { setParams } from '../router.js';
import { origin, alertLink, eventRows, EVENT_HEADERS, showEvent, newIncident, updateAlert } from './shared.js';

const CLASSES = [['true_positive', 'True positive: the behaviour was malicious or unauthorized'], ['false_positive', 'False positive: the rule was wrong'], ['benign', 'Benign: correct detection, expected activity'], ['undetermined', 'Undetermined: not enough evidence']];
export default (root, ctx) => (ctx.id ? detail(root, ctx.id) : list(root, ctx.params));

async function list(root, params) {
  const s = { q: params.q || '', status: params.status ?? 'open', severity: params.severity || '', tier: params.tier || '', mine: params.mine || '', sort: params.sort || '', rule: params.rule || '', technique: params.technique || '', page: 1 };
  const extra = s.rule || s.technique;
  mount(root, [head('Alert Management', 'Heuristic detections from every rule. An alert shows behaviour worth checking, not a confirmed attack.'), html`<div class="kpis" id="counts"></div>`,
    html`<section class="panel"><form class="filters" data-form="search"><label class="field grow"><span>Search title, address, user, host or ID</span><input name="q" value="${s.q}" maxlength="100"></label>
      ${select('status', 'Status', [['open', 'Open'], 'new', 'acknowledged', 'investigating', 'closed', ['', 'All']], s.status, 'filter')}${select('severity', 'Severity', [['', 'Any'], ...SEV], s.severity, 'filter')}${select('tier', 'Queue', [['', 'Any'], ['L1', 'L1'], ['L2', 'L2'], ['L3', 'L3']], s.tier, 'filter')}${select('mine', 'Assigned', [['', 'Anyone'], ['1', 'To me']], s.mine, 'filter')}${select('sort', 'Order', [['', 'Highest risk'], ['time', 'Newest']], s.sort, 'filter')}
      <button class="btn btn-primary" type="submit">Search</button>${extra && html`<a class="btn" href="#/alerts">Clear ${extra}</a>`}</form><div id="results"></div></section>`]);
  async function load() {
    const d = await get('/api/soc/alerts', { ...s, origin: origin() });
    const count = (list, key, value) => list.find((x) => x[key] === value)?.n || 0, st = d.counts.status;
    mount($(root, '#counts'), [['New', 'new'], ['Acknowledged', 'acknowledged'], ['Investigating', 'investigating'], ['Closed', 'closed']].map(([label, key]) => html`<a class="kpi" href="#/alerts?status=${key}"><span class="kpi-label">${label}</span><strong class="kpi-value">${num(count(st, 'status', key))}</strong></a>`));
    mount($(root, '#results'), [table(['Severity', 'Alert', 'Risk', 'Source', 'Target', 'Status', 'Queue', 'Assigned', 'Last activity', 'Origin'], d.alerts.map((a) => [sev(a.severity), alertLink(a), risk(a.risk_score), pivot('ip', a.src_ip), html`<span class="nowrap">${a.target_asset || '—'}</span>`, status(a.classification || a.status), a.tier, a.assignee || html`<span class="muted">Nobody</span>`, html`<span title="Detected ${a.detected_at} UTC">${when(a.last_seen)}</span>`, originTag(a.data_origin)]), empty('No matching alerts', 'Detection rules run on every event that arrives.')), pager(d, 'alert')]);
  }
  const apply = () => { Object.assign(s, Object.fromEntries(new FormData($(root, 'form'))), { page: 1 }); setParams('alerts', { ...s, page: '' }); return load(); };
  wire(root, { search: apply, filter: apply, page: (el) => { s.page = Number(el.dataset.page); return load(); } });
  await load();
  return () => (s.page === 1 ? load() : null);
}

async function detail(root, id) {
  let alert, rule, playbooks = [], analysts = [];
  async function load() {
    const d = await get(`/api/soc/alerts/${id}`);
    ({ alert, rule } = d);
    if (can('playbook.run') && !playbooks.length) playbooks = (await get('/api/soc/playbooks')).playbooks.filter((p) => p.trigger_type !== 'incident');
    if (can('incident.assign') && !analysts.length) ({ analysts } = await get('/api/soc/analysts'));
    const a = alert, triage = can('alert.triage'), open = a.status !== 'closed';
    const evidence = Object.entries(a.evidence).map(([k, v]) => [words(k), Array.isArray(v) ? v.join(', ') : v !== null && typeof v === 'object' ? JSON.stringify(v) : v]);
    mount(root, [
      html`<a href="#/alerts">${'\u2190'} All alerts</a>`,
      head(a.title, html`${a.alert_uid} · ${rule ? html`<a href="#/threats?rule=${a.rule_id}">${a.rule_id} ${rule.name}</a>` : a.rule_id} · detected ${ago(a.detected_at)}`, triage && html`
        ${a.status === 'new' && html`<button class="btn btn-primary" data-act="set" data-status="acknowledged" type="button">Acknowledge</button>`}
        ${a.status === 'acknowledged' && html`<button class="btn btn-primary" data-act="set" data-status="investigating" type="button">Start investigating</button>`}
        ${open && a.assignee_admin_id !== getUser().admin_id && html`<button class="btn" data-act="take" type="button">Assign to me</button>`}
        ${a.incident_id ? html`<a class="btn" href="#/incidents/${a.incident_id}">Incident #${a.incident_id}</a>` : open && can('incident.create') && html`<button class="btn" data-act="incident" type="button">Open incident</button>`}
        ${open ? html`<button class="btn" data-act="close" type="button">Close alert</button>` : html`<button class="btn" data-act="set" data-status="investigating" type="button">Reopen</button>`}`),
      a.data_origin === 'simulated' ? notice(`Raised from simulated demonstration data. ${d.disclaimer}`, 'tone-sim') : notice(d.disclaimer),
      html`<div class="grid-main"><div class="stack">
        ${panel('Summary', html`<div class="stack">${rule && html`<p>${rule.description}</p>`}${kv([['Severity', sev(a.severity)], ['Risk score', risk(a.risk_score)], ['Status', status(a.status)], a.classification && ['Classification', words(a.classification)], ['Category', words(a.category)], ['Source', a.src_ip && pivot('ip', a.src_ip)], ['Target', a.target_asset], ['User', a.username && pivot('username', a.username)], ['Host', a.hostname && pivot('hostname', a.hostname)], ['First seen (UTC)', when(a.first_seen)], ['Last seen (UTC)', when(a.last_seen)], ['Origin', originTag(a.data_origin)]])}${a.closure_note && html`<div><h3>Closure note</h3><p>${a.closure_note}</p></div>`}</div>`)}
        ${panel('Evidence', kv(evidence), { note: 'Values the rule measured' })}
        ${panel('Source events', table(EVENT_HEADERS, eventRows(d.events), a.legacy_alert_id ? empty('Stored by the Python analyzer', 'This alert counts sign-in events. Correlate the source to see them.') : empty('The source events are no longer stored')), { flush: true, note: `${num(a.event_count)} event${a.event_count === 1 ? '' : 's'} in this alert${a.event_count > d.events.length && d.events.length ? `, newest ${d.events.length} shown` : ''}` })}
        ${panel('Analyst notes', html`<div class="stack">${d.notes.length ? html`<ul class="log">${d.notes.map((n) => html`<li><header><span>${n.username || 'System'}</span>${when(n.created_at)}</header>${n.body}</li>`)}</ul>` : html`<p class="muted">No notes yet.</p>`}${triage && html`<form class="stack" data-form="note">${area('body', 'Add a note', '', 'rows="3" minlength="2" maxlength="2000" required')}<div><button class="btn" type="submit">Save note</button></div></form>`}</div>`)}
      </div><div class="stack">
        ${rule?.steps?.length && panel('Recommended investigation', html`<ol class="steps">${rule.steps.map((x) => html`<li>${x}</li>`)}</ol>`)}
        ${triage && panel('Ownership', html`<div class="fields">${select('tier', 'Queue', [['L1', 'L1'], ['L2', 'L2'], ['L3', 'L3']], a.tier, 'tier')}${can('incident.assign') ? html`<label class="field"><span>Assigned to</span><select data-change="assign">${options([['', 'Nobody'], ...analysts.map((x) => [x.admin_id, x.username])], a.assignee_admin_id ?? '')}</select></label>` : html`<div class="field"><span>Assigned to</span><strong>${a.assignee || 'Nobody'}</strong></div>`}</div>`)}
        ${panel('Why this risk score', html`<ul class="rows">${a.risk_factors.map((f) => html`<li><span>${words(f.factor)}</span><strong>+${f.points}</strong></li>`)}</ul>`, { note: `${a.risk_score} of 100` })}
        ${a.techniques.length > 0 && panel('MITRE ATT&CK', html`<ul class="rows">${a.techniques.map((t) => html`<li><span><a href="${t.url}" target="_blank" rel="noopener noreferrer">${t.id} ${t.name}</a><small>${t.description}</small></span></li>`)}</ul>`)}
        ${panel('Response', html`<div class="stack">${d.runs.length ? html`<ul class="rows">${d.runs.map((r) => html`<li><span>${r.name}<small>${ago(r.started_at)}</small></span><a href="#/automation">${status(r.status)}</a></li>`)}</ul>` : html`<p class="muted">No playbook has run.</p>`}${can('playbook.run') && playbooks.length > 0 && html`<form class="actions" data-form="run"><select name="playbook" aria-label="Playbook">${options(playbooks.map((p) => [p.playbook_id, p.name]))}</select><button class="btn" type="submit">${icon('play')}Run playbook</button></form>`}</div>`, { note: 'Disruptive steps always wait for approval' })}
        ${panel('Related alerts', d.related.length ? html`<ul class="rows">${d.related.map((r) => html`<li><span><a href="#/alerts/${r.alert_id}">${r.title}</a><small>${ago(r.detected_at)}</small></span>${sev(r.severity)}</li>`)}</ul>` : html`<p class="muted">No other alert shares this source, host or user.</p>`)}
      </div></div>`]);
  }
  const change = async (c) => { await updateAlert(id, c); await load(); };
  wire(root, {
    event: (el) => showEvent(el.dataset.id), set: (el) => change({ status: el.dataset.status }), take: () => change({ assignee_admin_id: getUser().admin_id, ...(alert.status === 'new' ? { status: 'acknowledged' } : {}) }),
    tier: (el) => change({ tier: el.value }), assign: (el) => change({ assignee_admin_id: el.value ? Number(el.value) : null }),
    note: async ({ body }) => { toast((await postJson(`/api/soc/alerts/${id}/notes`, { body })).message); await load(); },
    run: async ({ playbook }) => { toast((await postJson(`/api/soc/playbooks/${playbook}/run`, { alert_id: Number(id) })).message); await load(); },
    incident: () => newIncident({ title: alert.title, severity: alert.severity, source_ip: alert.src_ip || '', description: `Opened from ${alert.alert_uid} (${alert.rule_id}).`, alertIds: [alert.alert_id] }),
    close: () => openModal({ title: 'Close alert', confirm: 'Close alert', note: 'The classification feeds the false-positive rate of this rule.', body: html`${select('classification', 'Classification', CLASSES)}${area('closure_note', 'What did you find?', '', 'rows="3" minlength="4" maxlength="250" required')}`, onSubmit: (values) => change({ status: 'closed', ...values }) })
  });
  await load();
  return () => (root.querySelector('textarea')?.value ? null : load());
}
