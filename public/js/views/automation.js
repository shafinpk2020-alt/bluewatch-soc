import { get, postJson, patchJson } from '../api.js';
import { can } from '../store.js';
import { html, mount, wire, head, panel, kpi, table, select, openModal, toast, empty, sev, status, tag, when, ago, num, icon, SEV } from '../ui.js';

const step = (s) => html`<li><header><span class="strong">${s.position}. ${s.label}</span>${s.status === 'not_executed' ? tag('Not executed', 'tone-warn') : status(s.status)}</header>${s.output}${s.decided_by_name && html`<small class="muted"> Decided by ${s.decided_by_name}, ${ago(s.decided_at)}.</small>`}</li>`;
const about = (r) => (r.alert_id ? html`<a href="#/alerts/${r.alert_id}">${r.alert_title}</a>` : r.incident_id ? html`<a href="#/incidents/${r.incident_id}">Incident #${r.incident_id}</a>` : '—');
export default async function automation(root) {
  let d;
  async function draw() {
    d = await get('/api/soc/playbooks');
    mount(root, [head('Response Automation', 'Playbooks handle the routine steps. Blocking an address, disabling an account and isolating a host always wait for a person.'),
      html`<div class="kpis">${kpi('Waiting for approval', num(d.waiting.length), can('playbook.approve') ? 'You can decide these' : 'L3 analysts and administrators decide')}${kpi('Playbooks on', `${d.playbooks.filter((p) => p.enabled).length} of ${d.playbooks.length}`, 'Run when their trigger matches')}${kpi('Integrations connected', '0', 'No firewall, directory or EDR')}</div>`,
      panel('Waiting for approval', d.waiting.length ? html`<ul class="log">${d.waiting.map((r) => { const s = r.steps.find((x) => x.status === 'awaiting_approval'); return html`<li><header><span>${r.name} · ${ago(r.started_at)}</span>${r.severity && sev(r.severity)}</header><div class="stack"><div><strong>${s.label}</strong> for ${about(r)}</div>${can('playbook.approve') && html`<div class="actions"><button class="btn btn-sm btn-primary" type="button" data-act="approve" data-id="${s.step_id}" data-label="${s.label}" data-action="${s.action}">Approve</button><button class="btn btn-sm" type="button" data-act="reject" data-id="${s.step_id}">Reject</button><button class="btn btn-sm" type="button" data-act="run" data-id="${r.run_id}">Completed steps</button></div>`}</div></li>`; })}</ul>` : empty('Nothing is waiting')),
      panel('Playbooks', html`<ul class="log">${d.playbooks.map((p) => html`<li><header><span class="strong">${p.name}</span><span class="actions">${p.enabled ? tag('On', 'tone-good') : tag('Off')}${can('playbook.manage') && html`<button class="btn btn-sm" type="button" data-act="edit" data-id="${p.playbook_id}">Edit</button>`}</span></header><div class="stack"><p>${p.description}</p><p class="muted">${p.trigger_type === 'manual' ? 'Started by an analyst from an alert.' : `Starts on ${p.trigger_type === 'incident' ? 'incidents' : `alerts from ${p.trigger_rules.join(', ') || 'any rule'}`}, ${p.min_severity} severity or higher.`}</p><ol class="flow">${p.steps.map((s) => html`<li class="${s.requires_approval ? 'gate' : ''}">${s.requires_approval && icon('lock')}${s.label}</li>`)}</ol></div></li>`)}</ul>`, { note: 'A lock marks a step that needs approval' }),
      panel('Run history', table(['Started (UTC)', 'Playbook', 'For', 'Started by', 'Result', ''], d.runs.map((r) => [when(r.started_at), r.name, about(r), r.started_by_name || 'Trigger', status(r.status), html`<button class="btn btn-sm" type="button" data-act="run" data-id="${r.run_id}">Steps</button>`]), empty('No finished runs')), { flush: true })]);
  }
  const decide = async (id, approve) => { toast((await postJson(`/api/soc/playbooks/steps/${id}/decision`, { approve })).message); await draw(); };
  const EFFECT = { block_ip: 'The address goes on the BlueWatch block list. No firewall is connected, so traffic is not stopped.', disable_account: 'No directory is connected, so the step records your approval and the account stays enabled. Disable it yourself.', isolate_endpoint: 'No EDR is connected, so the step records your approval and the host stays online. Isolate it yourself.' };
  wire(root, {
    approve: (el) => openModal({ title: `${el.dataset.label}?`, confirm: 'Approve', danger: true, body: html`<p>${EFFECT[el.dataset.action]}</p>`, onSubmit: () => decide(el.dataset.id, true) }), reject: (el) => decide(el.dataset.id, false),
    run: (el) => { const r = [...d.waiting, ...d.runs].find((x) => String(x.run_id) === el.dataset.id); openModal({ title: r.name, note: `Started ${ago(r.started_at)} by ${r.started_by_name || 'its trigger'}`, body: html`<ul class="log">${r.steps.map(step)}</ul>` }); },
    edit: (el) => { const p = d.playbooks.find((x) => x.playbook_id === el.dataset.id); openModal({ title: p.name, note: 'The steps are fixed. Approval for disruptive steps cannot be turned off.', body: html`<div class="fields">${select('enabled', 'State', [['1', 'On'], ['0', 'Off']], p.enabled ? '1' : '0')}${p.trigger_type !== 'manual' && select('min_severity', 'Minimum severity', SEV, p.min_severity)}</div>`, onSubmit: async (v) => { toast((await patchJson(`/api/soc/playbooks/${p.playbook_id}`, { enabled: v.enabled === '1', min_severity: v.min_severity })).message); await draw(); } }); }
  });
  await draw();
  return draw;
}
