import { requestJson, postJson, patchJson } from '../api.js';
import { isAdmin } from '../store.js';
import { esc, dateText, toast, openModal } from '../ui.js';

export async function loadUsers() {
  const root = document.getElementById('view-users');
  if (!root) return;

  if (!isAdmin()) {
    root.innerHTML = '<div class="notice notice-error">Administrator access is required to manage SOC operators.</div>';
    return;
  }

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">ROLE-BASED ACCESS CONTROL (RBAC)</p>
          <h1>User &amp; Access Management</h1>
          <p class="muted">Provision and manage SOC administrators, tier-1/2 analysts, and read-only viewers.</p>
        </div>
        <div class="heading-actions">
          <button class="button button-primary" id="usrCreateBtn" type="button">＋ Add SOC Operator</button>
        </div>
      </div>

      <div class="notice notice-info mb-16">
        <strong>Role Permissions:</strong> <span class="mono">admin</span> (full platform + user/rule config) · <span class="mono">analyst</span> (triage alerts, incidents, blocklists, scans) · <span class="mono">viewer</span> (read-only monitoring access).
      </div>

      <article class="panel table-panel">
        <div class="table-scroll">
          <table>
            <thead><tr><th>ID</th><th>Username</th><th>Display Name</th><th>Role</th><th>Status</th><th>Last Login (UTC)</th><th>Created (UTC)</th><th>Action</th></tr></thead>
            <tbody id="usrRows"><tr><td colspan="8" class="empty-cell">Loading operators…</td></tr></tbody>
          </table>
        </div>
      </article>`;

    document.getElementById('usrCreateBtn')?.addEventListener('click', openCreateUserModal);
    document.getElementById('usrRows')?.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-edit-user]');
      if (btn) {
        const user = cachedUsers.find((u) => Number(u.admin_id) === Number(btn.dataset.editUser));
        if (user) openEditUserModal(user);
      }
    });

    root.dataset.rendered = '1';
  }

  await fetchUsers();
}

let cachedUsers = [];

async function fetchUsers() {
  const tbody = document.getElementById('usrRows');
  if (!tbody) return;
  try {
    const data = await requestJson('/api/users');
    cachedUsers = data.users || [];
    tbody.innerHTML = cachedUsers.map((u) => `
      <tr>
        <td class="mono">#${Number(u.admin_id)}</td>
        <td class="mono text-strong">${esc(u.username)}</td>
        <td>${esc(u.display_name || '—')}</td>
        <td><span class="badge ${u.role === 'admin' ? 'sev-high' : u.role === 'analyst' ? 'sev-low' : 'sev-info'}">${esc(u.role)}</span></td>
        <td>${Number(u.active) === 1 ? '<span class="badge outcome-success">Active</span>' : '<span class="badge outcome-failure">Disabled</span>'}</td>
        <td class="mono">${dateText(u.last_login_utc, true)}</td>
        <td class="mono">${dateText(u.created_at)}</td>
        <td><button class="button button-small button-secondary" data-edit-user="${Number(u.admin_id)}" type="button">Edit</button></td>
      </tr>`).join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${esc(err.message)}</td></tr>`;
  }
}

function openCreateUserModal() {
  openModal({
    eyebrow: 'PROVISION OPERATOR',
    title: 'Create SOC User Account',
    bodyHtml: `
      <div class="stack-form">
        <div class="two-fields">
          <div><label for="cuUser">Username (3-32 chars)</label><input id="cuUser" maxlength="32" placeholder="e.g. analyst.khan" required></div>
          <div><label for="cuRole">Role</label><select id="cuRole"><option value="analyst" selected>Analyst</option><option value="viewer">Viewer</option><option value="admin">Admin</option></select></div>
        </div>
        <div><label for="cuName">Display name (optional)</label><input id="cuName" maxlength="64" placeholder="e.g. Sara Khan"></div>
        <div><label for="cuPass">Password (12-200 characters)</label><input id="cuPass" type="password" maxlength="200" required></div>
      </div>`,
    confirmLabel: 'Create Operator',
    onConfirm: async (close) => {
      const res = await postJson('/api/users', {
        username: document.getElementById('cuUser').value.trim(),
        role: document.getElementById('cuRole').value,
        display_name: document.getElementById('cuName').value.trim(),
        password: document.getElementById('cuPass').value
      });
      close();
      toast(res.message);
      fetchUsers();
    }
  });
}

function openEditUserModal(user) {
  openModal({
    eyebrow: 'MODIFY OPERATOR',
    title: `Edit ${user.username}`,
    bodyHtml: `
      <div class="stack-form">
        <div class="two-fields">
          <div>
            <label for="euRole">Role</label>
            <select id="euRole">
              <option value="admin" ${user.role === 'admin' ? 'selected' : ''}>Admin</option>
              <option value="analyst" ${user.role === 'analyst' ? 'selected' : ''}>Analyst</option>
              <option value="viewer" ${user.role === 'viewer' ? 'selected' : ''}>Viewer</option>
            </select>
          </div>
          <div>
            <label for="euActive">Account Status</label>
            <select id="euActive">
              <option value="1" ${Number(user.active) === 1 ? 'selected' : ''}>Active</option>
              <option value="0" ${Number(user.active) === 0 ? 'selected' : ''}>Disabled</option>
            </select>
          </div>
        </div>
        <div><label for="euName">Display name</label><input id="euName" maxlength="64" value="${esc(user.display_name || '')}"></div>
        <div><label for="euPass">Reset password (leave blank to keep current)</label><input id="euPass" type="password" maxlength="200" placeholder="Minimum 12 characters"></div>
      </div>`,
    confirmLabel: 'Save Changes',
    onConfirm: async (close) => {
      const payload = {
        role: document.getElementById('euRole').value,
        active: document.getElementById('euActive').value === '1',
        display_name: document.getElementById('euName').value.trim()
      };
      const pass = document.getElementById('euPass').value;
      if (pass) payload.password = pass;
      const res = await patchJson(`/api/users/${Number(user.admin_id)}`, payload);
      close();
      toast(res.message);
      fetchUsers();
    }
  });
}
