import { get, postJson, patchJson } from '../api.js';
import { getUser } from '../store.js';
import { html, mount, wire, panel, table, select, field, openModal, toast, tag, when } from '../ui.js';

const ROLES = [['admin', 'Administrator', 'Everything, including users, keys and settings'], ['l3_analyst', 'L3 Analyst', 'Approves disruptive actions, tunes rules, assigns work, adds logs, reads the audit log'], ['l2_analyst', 'L2 Analyst', 'Investigates and manages incidents, runs playbooks, manages indicators'], ['l1_analyst', 'L1 Analyst', 'Triages alerts, opens incidents, adds notes'], ['analyst', 'Analyst (earlier version)', 'Same access as L2, kept for existing accounts'], ['viewer', 'Viewer', 'Reads everything, changes nothing']];
const label = (role) => ROLES.find((r) => r[0] === role)?.[1] || role;
export async function users(root) {
  let list = [];
  const draw = async () => {
    ({ users: list } = await get('/api/users'));
    mount(root, [panel('People', table(['Username', 'Name', 'Role', 'State', 'Last sign-in (UTC)', 'Created (UTC)', ''], list.map((u) => [html`<strong>${u.username}</strong>${u.admin_id === getUser().admin_id && html`<small>You</small>`}`, u.display_name || '—', label(u.role), u.active ? tag('Active', 'tone-good') : tag('Disabled', 'tone-bad'), when(u.last_login_utc), when(u.created_at), html`<button class="btn btn-sm" type="button" data-act="edit" data-id="${u.admin_id}">Edit</button>`])), { flush: true, actions: html`<button class="btn btn-sm btn-primary" type="button" data-act="add">Add user</button>` }),
      panel('What each role can do', html`<ul class="rows">${ROLES.map(([, name, text]) => html`<li><span><strong>${name}</strong><small>${text}</small></span></li>`)}</ul>`)]);
  };
  const common = (u) => html`<div class="fields">${select('role', 'Role', ROLES, u?.role || 'l1_analyst')}${field('display_name', 'Name', { value: u?.display_name || '', maxlength: 64 })}</div>`;
  wire(root, {
    add: () => openModal({ title: 'Add user', confirm: 'Add user', body: html`${field('username', 'Username', { required: true, minlength: 3, maxlength: 32, autocomplete: 'off' })}${common()}${field('password', 'Password', { type: 'password', required: true, minlength: 12, maxlength: 200, autocomplete: 'new-password' }, 'At least 12 characters')}`, onSubmit: async (v) => { toast((await postJson('/api/users', v)).message); await draw(); } }),
    edit: (el) => { const u = list.find((x) => String(x.admin_id) === el.dataset.id); openModal({ title: `Edit ${u.username}`, note: 'Disabling a user or changing the password ends their sessions.', body: html`${common(u)}${select('active', 'State', [['1', 'Active'], ['0', 'Disabled']], u.active ? '1' : '0')}${field('password', 'New password', { type: 'password', minlength: 12, maxlength: 200, autocomplete: 'new-password' }, 'Leave blank to keep the current one')}`, onSubmit: async ({ password, active, ...v }) => { toast((await patchJson(`/api/users/${u.admin_id}`, { ...v, active: active === '1', ...(password ? { password } : {}) })).message); await draw(); } }); }
  });
  await draw();
}
