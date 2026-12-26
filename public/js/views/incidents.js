import { get, postJson, patchJson } from '../api.js';
import { can, getUser } from '../store.js';
import { $, html, mount, wire, head, panel, table, select, options, field, area, openModal, toast, words, empty, sev, status, tag, risk, when, ago, originTag, pivot, kv, num, SEV, notice } from '../ui.js';
import { setParams } from '../router.js';
import { origin, newIncident } from './shared.js';

const STAGES = ['new', 'triage', 'investigation', 'containment', 'remediation', 'resolved', 'closed'];
const PRIORITY = [['P1', 'P1 Critical'], ['P2', 'P2 High'], ['P3', 'P3 Medium'], ['P4', 'P4 Low']];
export default (root, ctx) => (ctx.id ? detail(root, ctx.id) : list(root, ctx.params));

async function list(root, params) {
  const s = { q: params.q || '', stage: params.stage || '', severity: params.severity || '', mine: params.mine || '' };
  mount(root, [head('Incident Management', 'Cases from first triage to closure, with evidence and a full history.', can('incident.create') && html`<button class="btn btn-primary" type="button" data-act="create">Open incident</button>`), html`<div class="kpis" id="stages"></div>`,
    html`<section class="panel"><form class="filters" data-form="search"><label class="field grow"><span>Search title, description or address</span><input name="q" value="${s.q}" maxlength="100"></label>${select('stage', 'Stage', [['', 'Any'], ...STAGES], s.stage, 'filter')}${select('severity', 'Severity', [['', 'Any'], ...SEV], s.severity, 'filter')}${select('mine', 'Assigned', [['', 'Anyone'], ['1', 'To me']], s.mine, 'filter')}<button class="btn btn-primary" type="submit">Search</button></form><div id="results"></div></section>`]);
  async function load() {
    const d = await get('/api/incidents', { ...s, origin: origin() });
    mount($(root, '#stages'), STAGES.map((x) => html`<a class="kpi" href="#/incidents?stage=${x}"><span class="kpi-label">${words(x)}</span><strong class="kpi-value">${num(d.stage_counts[x])}</strong></a>`));
    mount($(root, '#results'), table(['Priority', 'Incident', 'Severity', 'Stage', '#Alerts', 'Assigned', 'Opened', 'Updated', 'Origin'], d.incidents.map((i) => [i.priority, html`<a class="title-cell" href="#/incidents/${i.incident_id}">${i.title}</a><small>#${i.incident_id}${i.source_ip ? ` · ${i.source_ip}` : ''}</small>`, sev(i.severity), html`${status(i.stage)}${i.escalated ? tag('Escalated', 'tone-bad') : ''}`, i.alert_count, i.assignee_username || html`<span class="muted">Nobody</span>`, when(i.created_at), html`<span class="nowrap">${ago(i.updated_at)}</span>`, originTag(i.data_origin)]), empty('No matching incidents', 'Playbooks open incidents from serious alerts. You can also open one yourself.')));
  }
  const apply = () => { Object.assign(s, Object.fromEntries(new FormData($(root, 'form')))); setParams('incidents', s); return load(); };
  wire(root, { search: apply, filter: apply, create: () => newIncident() });
  await load();
  return load;
}

async function detail(root, id) {
  let d;
  const url = `/api/incidents/${id}`;
  async function load() {
    d = await get(url);
    const i = d.incident, manage = can('incident.manage'), note = can('incident.note'), at = STAGES.indexOf(i.stage), me = getUser().admin_id;
    const allowed = d.next_stages.filter((x) => manage || (note && ['triage', 'investigation'].includes(x)));
    const forward = allowed.filter((x) => STAGES.indexOf(x) > at), back = allowed.filter((x) => STAGES.indexOf(x) < at);
    const timeline = [...d.notes.map((n) => ({ at: n.created_at, who: n.username || 'Automation', kind: n.kind, text: n.body })), ...d.alerts.map((a) => ({ at: a.first_seen, who: a.rule_id, kind: 'activity', text: html`First activity: <a href="#/alerts/${a.alert_id}">${a.title}</a>` }))].sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
    mount(root, [
      html`<a href="#/incidents">${'\u2190'} All incidents</a>`,
      head(`#${i.incident_id} ${i.title}`, html`${i.priority} · opened ${ago(i.created_at)} by ${i.created_by_username || 'automation'} · ${i.assignee_username ? `assigned to ${i.assignee_username}` : 'not assigned'}`, html`
        ${forward.map((x, n) => html`<button class="btn ${n === 0 && x !== 'resolved' || forward.length === 1 ? 'btn-primary' : ''}" type="button" data-act="stage" data-stage="${x}">${{ triage: 'Start triage', investigation: 'Start investigation', containment: 'Move to containment', remediation: 'Move to remediation', resolved: 'Resolve', closed: 'Close' }[x]}</button>`)}
        ${back.map((x) => html`<button class="btn" type="button" data-act="stage" data-stage="${x}">${at >= 5 ? 'Reopen' : `Back to ${x}`}</button>`)}
        ${note && i.assignee_admin_id !== me && html`<button class="btn" type="button" data-act="take">Assign to me</button>`}`),
      i.data_origin === 'simulated' && notice('This incident was opened from simulated demonstration data.', 'tone-sim'),
      html`<section class="panel"><div class="panel-body"><ol class="stages" aria-label="Lifecycle">${STAGES.map((x, n) => html`<li class="${n < at ? 'done' : n === at ? 'now' : ''}">${words(x)}</li>`)}</ol></div></section>`,
      html`<div class="grid-main"><div class="stack">
        ${panel('Description', html`<p>${i.description || html`<span class="muted">No description.</span>`}</p>`, { actions: manage && html`<button class="btn btn-sm" type="button" data-act="edit">Edit</button>` })}
        ${panel('Linked alerts', table(['Severity', 'Alert', 'Risk', 'Source', 'Target', 'Status'], d.alerts.map((a) => [sev(a.severity), html`<a class="title-cell" href="#/alerts/${a.alert_id}">${a.title}</a><small>${a.alert_uid}</small>`, risk(a.risk_score), pivot('ip', a.src_ip), html`<span class="nowrap">${a.target_asset || '—'}</span>`, status(a.status)]), 'No alerts linked.'), { flush: true, actions: manage && html`<button class="btn btn-sm" type="button" data-act="link">Link alert</button>` })}
        ${panel('Evidence', table(['Type', 'Reference', 'Description', 'Added'], d.evidence.map((e) => [words(e.kind), html`<span class="mono">${e.reference}</span>${e.sha256 && html`<small class="mono">SHA-256 ${e.sha256}</small>`}`, html`${e.description}${e.snapshot && html`<small>${e.snapshot.event_time} UTC: ${e.snapshot.message}</small>`}`, html`${e.username || 'System'}<small>${when(e.created_at)}</small>`]), 'No evidence recorded.'), { flush: true, note: 'Events are copied here, so they survive log retention', actions: manage && html`<button class="btn btn-sm" type="button" data-act="evidence">Add evidence</button>` })}
        ${panel('Investigation timeline', html`<div class="stack"><ul class="log">${timeline.map((t) => html`<li><header><span>${t.who} · ${words(t.kind)}</span>${when(t.at)}</header>${t.text}</li>`)}</ul>${note && html`<form class="stack" data-form="note">${area('body', 'Add an investigation note', '', 'rows="3" minlength="4" maxlength="2000" required')}<div><button class="btn" type="submit">Save note</button></div></form>`}</div>`, { note: 'Alert activity and analyst actions in time order, UTC' })}
      </div><div class="stack">
        ${panel('Case details', html`<div class="stack">${manage ? html`<div class="fields">${select('priority', 'Priority', PRIORITY, i.priority, 'set')}${select('severity', 'Severity', SEV, i.severity, 'set')}${can('incident.assign') && html`<label class="field"><span>Assigned to</span><select name="assignee_admin_id" data-change="set">${options([['', 'Nobody'], ...d.operators.filter((o) => o.role !== 'viewer').map((o) => [o.admin_id, o.username])], i.assignee_admin_id ?? '')}</select></label>`}</div><label class="check"><input type="checkbox" data-change="escalate" ${i.escalated ? html`checked` : ''}> Escalated</label>` : kv([['Priority', i.priority], ['Severity', sev(i.severity)], ['Assigned to', i.assignee_username || 'Nobody'], ['Escalated', i.escalated ? 'Yes' : 'No']])}${kv([['Source', i.source_ip && pivot('ip', i.source_ip)], ['Origin', originTag(i.data_origin)], ['Opened (UTC)', when(i.created_at)], ['Contained (UTC)', i.contained_at && when(i.contained_at)], ['Resolved (UTC)', i.resolved_at && when(i.resolved_at)]])}</div>`)}
        ${panel('Resolution', html`<div class="stack"><div><h3>Root cause</h3><p>${i.root_cause || html`<span class="muted">Not recorded yet.</span>`}</p></div><div><h3>Resolution</h3><p>${i.resolution_note || html`<span class="muted">Needed before the incident can be resolved.</span>`}</p></div></div>`, { actions: manage && html`<button class="btn btn-sm" type="button" data-act="document">Edit</button>` })}
        ${panel('Response', d.runs.length ? html`<ul class="rows">${d.runs.map((r) => html`<li><span>${r.name}<small>${ago(r.started_at)}</small></span><a href="#/automation">${status(r.status)}</a></li>`)}</ul>` : html`<p class="muted">No playbook has run.</p>`)}
        ${panel('Audit history', d.history.length ? html`<ul class="log">${d.history.map((h) => html`<li><header><span>${h.username || 'System'} · ${h.action}</span>${when(h.created_at)}</header>${h.detail}</li>`)}</ul>` : html`<p class="muted">No analyst has changed this incident.</p>`)}
      </div></div>`]);
  }
  const patch = async (change) => { try { toast((await patchJson(url, change)).message); } finally { await load(); } };
  const resolution = (title, confirm, extra) => openModal({ title, confirm, body: html`${area('root_cause', 'Root cause', d.incident.root_cause, 'rows="3" maxlength="2000"')}${area('resolution_note', 'What was done to resolve it', d.incident.resolution_note, 'rows="4" minlength="4" maxlength="2000" required')}`, onSubmit: (v) => patch({ ...v, ...extra }) });
  wire(root, {
    stage: (el) => (el.dataset.stage === 'resolved' ? resolution('Resolve incident', 'Resolve', { stage: 'resolved' }) : patch({ stage: el.dataset.stage })),
    document: () => resolution('Resolution record', 'Save', {}), take: () => patch({ assignee_admin_id: getUser().admin_id }),
    set: (el) => patch({ [el.name]: el.value || null }), escalate: (el) => patch({ escalated: el.checked }),
    note: async ({ body }) => { toast((await postJson(`${url}/notes`, { body })).message); await load(); },
    edit: () => openModal({ title: 'Edit incident', body: html`${field('title', 'Title', { value: d.incident.title, minlength: 4, maxlength: 140, required: true })}${area('description', 'Description', d.incident.description, 'rows="5" maxlength="2000"')}`, onSubmit: patch }),
    link: async () => { const { alerts } = await get('/api/soc/alerts', { status: 'open', limit: 200 }); const left = alerts.filter((a) => !d.alerts.some((x) => x.alert_id === a.alert_id)); openModal({ title: 'Link alert', confirm: 'Link alert', body: left.length ? select('alert_id', 'Open alert', left.map((a) => [a.alert_id, `${a.alert_uid} ${a.title}`])) : empty('Every open alert is already linked'), onSubmit: left.length ? async (v) => { toast((await postJson(`${url}/alerts`, { alert_id: Number(v.alert_id) })).message); await load(); } : null }); },
    evidence: () => openModal({ title: 'Add evidence', confirm: 'Add evidence', body: html`${select('kind', 'Type', [['event', 'Stored event'], ['ioc', 'Indicator'], ['file', 'File'], ['log', 'Log extract'], ['other', 'Other']])}${field('reference', 'Reference', { required: true, maxlength: 500 }, 'An event ID, indicator, file name or location. Files are referenced, not uploaded.')}${area('description', 'Why it matters', '', 'rows="3" minlength="4" maxlength="1000" required')}${field('sha256', 'SHA-256 (optional)', { maxlength: 64, pattern: '[A-Fa-f0-9]{64}' })}`, onSubmit: async (v) => { toast((await postJson(`${url}/evidence`, v)).message); await load(); } })
  });
  await load();
  return () => ([...root.querySelectorAll('textarea')].some((t) => t.value) ? null : load());
}
