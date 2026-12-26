import { get, postJson, patchJson } from '../api.js';
import { can } from '../store.js';
import { html, mount, wire, head, panel, table, tabs, options, select, field, openModal, toast, empty, sev, status, tag, ago, when, num, notice, pivot, risk, SEV } from '../ui.js';

export default (root, ctx) => (ctx.id === 'signins' ? signins(root) : rules(root, ctx.params));
const top = (active, actions) => [head('Detection Rules', 'Heuristic rules that turn events into alerts. Tune the thresholds to your environment.', actions), tabs([['#/threats', 'Rules'], ['#/threats/signins', 'Sign-in patterns']], active)];

async function rules(root, params) {
  let d;
  async function draw() {
    d = await get('/api/soc/rules');
    mount(root, [...top('#/threats', can('alert.triage') && html`<button class="btn btn-primary" type="button" data-act="scan">Run on stored events</button>`),
      panel('Rules', table(['Rule', 'Severity', 'Settings', 'ATT&CK', '#Alerts', '#Open', '#False positives', 'Last alert', 'State', ''], d.rules.map((r) => [html`<strong class="title-cell">${r.name}</strong><small>${r.rule_id}: ${r.description}</small>`, sev(r.severity), r.legacy ? html`<small>Set in System Administration</small>` : html`${Object.entries(r.param_specs).map(([k, s]) => html`<small>${s.label}: <strong>${num(r.params[k])}</strong></small>`)}`, html`${r.techniques.map((t) => html`<small><a href="${t.url}" target="_blank" rel="noopener noreferrer" title="${t.name}">${t.id}</a></small>`)}`, r.stats.alerts ? html`<a href="#/alerts?status=&rule=${r.rule_id}">${num(r.stats.alerts)}</a>` : 0, num(r.stats.open), num(r.stats.fp), html`<span class="nowrap">${ago(r.stats.last)}</span>`, r.enabled ? tag('On', 'tone-good') : tag('Off'), can('rule.manage') && !r.legacy && html`<button class="btn btn-sm" type="button" data-act="edit" data-id="${r.rule_id}">Edit</button>`])), { flush: true, note: `${d.rules.filter((r) => r.enabled).length} of ${d.rules.length} on. Last run ${ago(d.last_run)}.` })]);
  }
  const edit = (id) => {
    const r = d.rules.find((x) => x.rule_id === id);
    if (!r || r.legacy) return;
    openModal({ title: `${r.rule_id} ${r.name}`, note: r.description, body: html`<div class="fields">${select('enabled', 'State', [['1', 'On'], ['0', 'Off']], r.enabled ? '1' : '0')}${select('severity', 'Base severity', SEV, r.severity)}</div><div class="fields">${Object.entries(r.param_specs).map(([k, s]) => field(`p_${k}`, s.label, { type: 'number', min: s.min, max: s.max, value: r.params[k], required: true }, `${num(s.min)} to ${num(s.max)}`))}</div>`,
      onSubmit: async (v) => { toast((await patchJson(`/api/soc/rules/${id}`, { enabled: v.enabled === '1', severity: v.severity, params: Object.fromEntries(Object.entries(v).filter(([k]) => k.startsWith('p_')).map(([k, x]) => [k.slice(2), Number(x)])) })).message); await draw(); } });
  };
  wire(root, { edit: (el) => edit(el.dataset.id), scan: () => openModal({ title: 'Run rules on stored events', confirm: 'Run now', note: 'New events are checked as they arrive. Use this after changing a threshold. Events already in an alert are not reported twice.', body: field('days', 'Days to check', { type: 'number', min: 1, max: 400, value: 7, required: true }), onSubmit: async ({ days }) => { toast((await postJson('/api/soc/rules/scan', { days: Number(days) })).message); await draw(); } }) });
  await draw();
  if (params.rule && can('rule.manage')) edit(params.rule);
}
let hours = 24;
async function signins(root) {
  async function draw() {
    const d = await get('/api/threats', { hours });
    const ip = (r) => html`${pivot('ip', r.source_ip)}<small>${r.address_context}</small>`;
    mount(root, [...top('#/threats/signins', html`<select data-change="hours" aria-label="Period">${options([['24', 'Last 24 hours'], ['168', 'Last 7 days'], ['720', 'Last 30 days']], hours)}</select>${can('event.simulate') && html`<button class="btn btn-primary" type="button" data-act="analyze">Run Python analyzer</button>`}`),
      notice(`The Python analyzer raises an alert at ${d.rule.threshold} failures within ${d.rule.window_minutes} minutes. The other tables are live previews of simulated sign-ins and create no alerts.`),
      panel('Analyzer alerts', table(['Severity', 'User', 'Source', '#Failures', 'First seen (UTC)', 'Last seen (UTC)', 'Status'], d.stored_alerts.map((a) => [sev(a.display_band), a.username, pivot('ip', a.source_ip), a.failure_count, when(a.first_seen_utc), when(a.last_seen_utc), status(a.status === 'reviewing' ? 'acknowledged' : a.status)]), empty('No analyzer alerts', 'Record failed sign-ins with the simulator, then run the analyzer.')), { flush: true, note: 'These also appear in Alert Management as BW-000' }),
      html`<div class="grid-2">
        ${panel('Repeated failures', table(['User', 'Source', '#Failures', 'Score'], d.groups.map((g) => [g.username, ip(g), g.failure_count, risk(g.score)]), 'None in this period.'), { flush: true })}
        ${panel('Many accounts from one source', table(['Source', '#Accounts', '#Failures', 'Score'], d.same_ip.map((r) => [ip(r), r.accounts, r.failures, risk(r.score)]), 'None in this period.'), { flush: true })}
        ${panel('Failures followed by success', table(['User', 'Source', '#Failures', '#Successes', 'Score'], d.unusual.map((r) => [r.username, ip(r), r.failures, r.successes, risk(r.score)]), 'None in this period.'), { flush: true })}
        ${panel('Source scores', table(['Source', '#Failures', '#Open alerts', 'Score', 'Block list'], d.ip_threats.map((r) => [pivot('ip', r.source_ip), r.failures, r.open_alerts, risk(r.score), r.is_blocked ? tag('Blocked', 'tone-bad') : 'No']), 'None in this period.'), { flush: true })}</div>`]);
  }
  wire(root, { hours: (el) => { hours = Number(el.value); return draw(); }, analyze: async () => { toast((await postJson('/api/threats/scan')).message); await draw(); } });
  await draw();
}
