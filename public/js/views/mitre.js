import { get } from '../api.js';
import { html, mount, wire, head, panel, kpi, options, openDrawer, num, tag, empty } from '../ui.js';

let days = 30;
export default async function mitre(root) {
  let d;
  const cell = (t) => html`<button class="tech ${t.status === 'gap' ? '' : t.status}" type="button" data-act="open" data-id="${t.id}"><b>${t.id}${t.alerts ? ` · ${t.alerts} alert${t.alerts === 1 ? '' : 's'}` : ''}</b>${t.name}${t.partial && html`<small> (${t.subs.filter((s) => s.status === 'covered').length} of ${t.sub_total} sub-techniques)</small>`}</button>`;
  async function draw() {
    d = await get('/api/soc/mitre', { days });
    const { totals: t } = d;
    mount(root, [head('MITRE ATT&CK', `Which techniques the detection rules look for, and where the gaps are. ATT&CK Enterprise v${d.version}.`, html`<select data-change="days" aria-label="Alert period">${options([['7', 'Alerts: last 7 days'], ['30', 'Alerts: last 30 days'], ['90', 'Alerts: last 90 days']], days)}</select>`),
      html`<div class="kpis">${kpi('Techniques covered', `${t.covered} of ${t.techniques}`, `${Math.round((t.covered / t.techniques) * 100)}% have at least one enabled rule`)}${kpi('Tactics covered', `${d.tactics.filter((x) => x.covered).length} of ${d.tactics.length}`, 'With at least one technique')}${kpi('Turned off', num(t.disabled), 'Mapped only to disabled rules')}${kpi('Techniques seen', num(d.techniques.filter((x) => x.alerts).length), `In alerts, last ${days} days`)}</div>`,
      panel('Coverage matrix', html`<div class="matrix" tabindex="0" role="region" aria-label="ATT&CK matrix">${d.tactics.map((x) => { const list = d.techniques.filter((k) => k.tactics.includes(x.key)), on = list.filter((k) => k.status !== 'gap').sort((a, b) => b.alerts - a.alerts), gaps = list.filter((k) => k.status === 'gap'); return html`<section><header><h3>${x.name}</h3><small class="muted">${x.covered} of ${x.total}</small></header>${on.map(cell)}<details><summary>${gaps.length} not covered</summary>${gaps.map(cell)}</details></section>`; })}</div>`, { flush: true, note: d.note, actions: html`<div class="legend"><span><i class="key c1"></i>Covered</span><span>Dashed: rule turned off</span></div>` }),
      html`<p class="muted">${d.notice}</p>`]);
  }
  wire(root, {
    days: (el) => { days = Number(el.value); return draw(); },
    open: (el) => {
      const t = d.techniques.find((x) => x.id === el.dataset.id), rules = [...t.rules, ...t.subs.flatMap((s) => s.rules)].filter((r, i, all) => all.findIndex((x) => x.rule_id === r.rule_id) === i);
      openDrawer({ title: `${t.id} ${t.name}`, note: t.tactics.map((k) => d.tactics.find((x) => x.key === k)?.name).join(', '), body: html`${t.description && html`<p>${t.description}</p>`}<div class="actions"><a class="btn btn-sm" href="${t.url}" target="_blank" rel="noopener noreferrer">Open on attack.mitre.org</a>${t.alerts > 0 && html`<a class="btn btn-sm" href="#/alerts?status=&technique=${t.id}">${t.alerts} alert${t.alerts === 1 ? '' : 's'}</a>`}</div>
        <div><h3>Detection rules</h3>${rules.length ? html`<ul class="rows">${rules.map((r) => html`<li><a href="#/threats?rule=${r.rule_id}">${r.rule_id} ${r.name}</a>${r.enabled ? tag('On', 'tone-good') : tag('Off')}</li>`)}</ul>` : empty('No rule looks for this technique')}</div>
        ${t.subs.length > 0 && html`<div><h3>Mapped sub-techniques</h3><ul class="rows">${t.subs.map((s) => html`<li><span><a href="${s.url}" target="_blank" rel="noopener noreferrer">${s.id} ${s.name}</a><small>${s.description}</small></span><span class="muted nowrap">${s.alerts} alert${s.alerts === 1 ? '' : 's'}</span></li>`)}</ul></div>`}` });
    }
  });
  await draw();
}
