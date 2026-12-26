import { get } from '../api.js';
import { can, getUser } from '../store.js';
import { html, mount, wire, head, panel, kpi, tabs, table, sev, status, risk, ago, num, originTag, empty } from '../ui.js';
import { alertLink, updateAlert } from './shared.js';

const alerts = (rows, none, claim) => table(['Severity', 'Alert', 'Risk', 'Target', 'Status', 'Detected', 'Origin', ''], rows.map((a) => [sev(a.severity), alertLink(a), risk(a.risk_score), a.target_asset || '—', status(a.status), html`<span class="nowrap">${ago(a.detected_at)}</span>`, originTag(a.data_origin), claim && can('alert.triage') && !a.assignee ? html`<button class="btn btn-sm" type="button" data-act="take" data-id="${a.alert_id}" data-status="${a.status}">Take</button>` : a.assignee || '']), empty(none));
const cases = (rows, none) => table(['Priority', 'Incident', 'Severity', 'Stage', 'Assigned', 'Updated'], rows.map((i) => [i.priority, html`<a class="title-cell" href="#/incidents/${i.incident_id}">${i.title}</a><small>#${i.incident_id}</small>`, sev(i.severity), status(i.stage), i.assignee || html`<span class="muted">Nobody</span>`, html`<span class="nowrap">${ago(i.updated_at)}</span>`]), empty(none));

export default async function workspace(root, { id }) {
  const role = getUser().role, tab = id || { l1_analyst: 'l1', l2_analyst: 'l2', analyst: 'l2', l3_analyst: 'l3' }[role] || 'mine';
  async function load() {
    const d = await get('/api/soc/workspace');
    const views = {
      mine: () => [panel('My alerts', alerts(d.mine.alerts, 'No alerts assigned to you'), { flush: true }), panel('My incidents', cases(d.mine.incidents, 'No incidents assigned to you'), { flush: true })],
      l1: () => [html`<div class="kpis">${kpi('Waiting for triage', num(d.l1.queue.length), 'Unassigned alerts in the L1 queue')}${kpi('Closed by you today', num(d.l1.closed_today), 'UTC day')}${kpi('False positives', num(d.l1.false_positives_7d), 'Whole team, 7 days')}</div>`, panel('L1 triage queue', alerts(d.l1.queue, 'The queue is empty', true), { flush: true, note: 'Highest risk first. Take an alert, check it, then close it or move it to L2.' })],
      l2: () => [html`<div class="kpis">${kpi('Escalated alerts', num(d.l2.queue.length), 'In the L2 queue')}${kpi('Active cases', num(d.l2.incidents.length), 'Triage to containment')}</div>`, panel('L2 investigation queue', alerts(d.l2.queue, 'No alerts in the L2 queue', true), { flush: true }), panel('Cases in progress', cases(d.l2.incidents, 'No cases in progress'), { flush: true, actions: html`<a class="btn btn-sm" href="#/hunting">Correlate events</a>` })],
      l3: () => [html`<div class="kpis">${kpi('Alerts in L3', num(d.l3.queue.length), 'Need advanced analysis')}${kpi('Waiting for approval', num(d.l3.approvals), 'Playbook steps', { href: '#/automation' })}${kpi('Unassigned incidents', num(d.l3.unassigned.length), 'Need an owner')}</div>`, panel('L3 queue', alerts(d.l3.queue, 'No alerts in the L3 queue', true), { flush: true }), panel('Unassigned incidents', cases(d.l3.unassigned, 'Every active incident has an owner'), { flush: true }),
        panel('Rules to tune', table(['Rule', '#Alerts', '#False positives', '#False-positive rate', '#Average risk'], d.l3.noisy_rules.map((r) => [html`<a href="#/threats?rule=${r.rule_id}">${r.name}</a>`, r.alerts, r.false_positive, r.false_positive_rate === null ? 'n/a' : `${r.false_positive_rate}%`, r.average_risk]), 'No detections in the last 30 days.'), { flush: true, note: 'Last 30 days, most alerts first' })]
    };
    const active = Object.hasOwn(views, tab) ? tab : 'mine';
    mount(root, [head('My Workspace', 'Work assigned to you and the shared queue of each analyst tier.'), tabs([['#/workspace/mine', 'Assigned to me', d.mine.alerts.length + d.mine.incidents.length], ['#/workspace/l1', 'L1 Triage', d.l1.queue.length], ['#/workspace/l2', 'L2 Investigation', d.l2.queue.length], ['#/workspace/l3', 'L3 Advanced', d.l3.queue.length]], `#/workspace/${active}`), ...views[active]()]);
  }
  wire(root, { take: async (el) => { await updateAlert(el.dataset.id, { assignee_admin_id: getUser().admin_id, ...(el.dataset.status === 'new' ? { status: 'acknowledged' } : {}) }); await load(); } });
  await load();
  return load;
}
