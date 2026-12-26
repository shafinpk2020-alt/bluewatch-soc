import { get, postJson } from '../api.js';
import { can, getUser } from '../store.js';
import { $, html, mount, wire, head, panel, field, toast, kv, notice, openModal, num, ago } from '../ui.js';

/** Platform settings, shown inside System Administration. */
export async function platform(root) {
  const draw = async () => {
    const [{ settings: s }, a] = await Promise.all([get('/api/settings'), get('/api/soc/admin/status')]), stream = a.demo.stream;
    mount(root, html`<div class="grid-2">
      ${can('demo.manage') && panel('Demonstration data', html`<div class="stack"><p>An invented attack in all seven log formats, enough to trigger every rule. Each record is marked as simulated and can be removed without touching collected data.</p>
        <div class="actions">${a.demo.loaded ? html`<button class="btn btn-danger" type="button" data-act="clear">Remove simulated data</button>` : html`<button class="btn btn-primary" type="button" data-act="demo" data-do="load">Load dataset</button>`}${stream?.running ? html`<button class="btn" type="button" data-act="demo" data-do="stop_stream">Stop live simulation</button>` : html`<button class="btn" type="button" data-act="demo" data-do="start_stream">Simulate live events for 10 minutes</button>`}</div></div>`)}
      ${can('settings.manage') && panel('Event retention', html`<form class="stack" data-form="retention">${field('days', 'Days to keep events', { type: 'number', min: 0, max: 3650, value: a.retention_days, required: true }, '0 keeps everything. Events linked to an alert are never removed.')}<div><button class="btn btn-primary" type="submit">Save</button></div></form>`)}
      ${can('settings.manage') && panel('Python analyzer', html`<form class="stack" data-form="analyzer"><div class="fields">${field('threshold', 'Failures', { type: 'number', min: 3, max: 100, value: s.threshold, required: true })}${field('window_minutes', 'Within minutes', { type: 'number', min: 1, max: 120, value: s.window_minutes, required: true })}</div><p class="muted">Last run: ${ago(s.last_analyzer_run_utc)}. It checks sign-ins from the simulator only.</p><div class="actions"><button class="btn btn-primary" type="submit">Save</button><button class="btn" type="button" data-act="analyze">Run now</button></div></form>`)}</div>`);
  };
  const demo = async (action) => { toast((await postJson('/api/soc/admin/demo', { action, minutes: 10 })).message); await draw(); };
  wire(root, {
    demo: (el) => demo(el.dataset.do), clear: () => openModal({ title: 'Remove simulated data?', confirm: 'Remove', danger: true, note: 'Deletes simulated events, alerts, incidents, indicators and endpoints, with any notes on them. Collected data stays.', onSubmit: () => demo('clear') }),
    retention: async ({ days }) => { const save = async () => { toast((await postJson('/api/soc/admin/retention', { days: Number(days) })).message); await draw(); }; if (Number(days) > 0) openModal({ title: `Delete events older than ${num(days)} days?`, confirm: 'Turn on retention', danger: true, note: 'Older events are deleted once a day and cannot be recovered.', onSubmit: save }); else await save(); },
    analyzer: async (v) => { toast((await postJson('/api/settings', { threshold: Number(v.threshold), window_minutes: Number(v.window_minutes) })).message); }, analyze: async () => { toast((await postJson('/api/threats/scan')).message); await draw(); }
  });
  await draw();
}
/** My Account: available to every role. */
export default async function account(root) {
  const u = getUser();
  mount(root, [head('My Account', 'Your access and password.'), html`<div class="grid-2">${panel('Access', html`<div class="stack">${kv([['Username', u.username], ['Name', u.display_name], ['Role', u.role_label]])}<div><h3>Permissions</h3><p>${u.permissions.length ? u.permissions.join(', ') : 'Read only'}</p></div></div>`)}
    ${panel('Change password', html`<form class="stack" data-form="password">${field('current_password', 'Current password', { type: 'password', required: true, autocomplete: 'current-password' })}${field('new_password', 'New password', { type: 'password', required: true, minlength: 12, maxlength: 200, autocomplete: 'new-password' }, 'At least 12 characters')}${field('confirm', 'New password again', { type: 'password', required: true, autocomplete: 'new-password' })}<div><button class="btn btn-primary" type="submit">Change password</button></div></form><div id="message"></div>`)}</div>`]);
  wire(root, { password: async (v, form) => { if (v.new_password !== v.confirm) throw new Error('The new passwords do not match.'); const r = await postJson('/api/auth/password', { current_password: v.current_password, new_password: v.new_password }); form.reset(); mount($(root, '#message'), notice(r.message)); } });
}
