import { requestJson, postJson, patchJson } from '../api.js';
import { canMutate, consumePendingTarget } from '../store.js';
import { esc, dateText, sevBadge, statusBadge, toast, openModal, openDrawer } from '../ui.js';
import { refreshTopbarStatus } from '../app.js';

let cachedOperators = [];

export async function loadIncidents() {
  const root = document.getElementById('view-incidents');
  if (!root) return;

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">CASE &amp; RESPONSE WORKFLOW</p>
          <h1>Security Incident Management</h1>
          <p class="muted">Track security investigations from triage through escalation, resolution, and closure with full audit notes.</p>
        </div>
        <div class="heading-actions">
          ${canMutate() ? '<button class="button button-primary" id="incCreateBtn" type="button">＋ Create Incident</button>' : ''}
        </div>
      </div>

      <div class="kpi-grid" id="incStatusStrip"></div>

      <article class="panel table-panel">
        <div class="filters-row">
          <div class="search-box">
            <span aria-hidden="true">⌕</span>
            <input id="incSearch" type="search" maxlength="100" placeholder="Search title, description, or IP…">
          </div>
          <select id="incStatusFilter" aria-label="Filter by status">
            <option value="">All statuses</option>
            <option value="new">New</option>
            <option value="investigating">Investigating</option>
            <option value="escalated">Escalated</option>
            <option value="resolved">Resolved</option>
            <option value="closed">Closed</option>
          </select>
          <select id="incSeverityFilter" aria-label="Filter by severity">
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <button id="incApplyBtn" class="button button-secondary" type="button">Filter</button>
        </div>

        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>ID</th><th>Severity</th><th>Title</th><th>Status</th><th>Assignee</th><th>Source IP</th><th>Updated (UTC)</th><th>Action</th></tr>
            </thead>
            <tbody id="incRows"><tr><td colspan="8" class="empty-cell">Loading incidents…</td></tr></tbody>
          </table>
        </div>
      </article>`;

    document.getElementById('incApplyBtn')?.addEventListener('click', fetchIncidents);
    document.getElementById('incSearch')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') fetchIncidents(); });
    document.getElementById('incStatusFilter')?.addEventListener('change', fetchIncidents);
    document.getElementById('incSeverityFilter')?.addEventListener('change', fetchIncidents);
    document.getElementById('incCreateBtn')?.addEventListener('click', openCreateIncidentModal);
    document.getElementById('incRows')?.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-open-incident]');
      if (btn) openIncidentWorkspace(Number(btn.dataset.openIncident));
    });

    root.dataset.rendered = '1';
  }

  await fetchIncidents();

  const pendingId = consumePendingTarget('incidentId');
  if (pendingId) openIncidentWorkspace(pendingId);
}

async function fetchIncidents() {
  const tbody = document.getElementById('incRows');
  const strip = document.getElementById('incStatusStrip');
  if (!tbody) return;

  const params = new URLSearchParams({
    q: document.getElementById('incSearch')?.value.trim() || '',
    status: document.getElementById('incStatusFilter')?.value || '',
    severity: document.getElementById('incSeverityFilter')?.value || ''
  });

  try {
    const data = await requestJson(`/api/incidents?${params}`);
    cachedOperators = data.operators || [];
    const list = data.incidents || [];

    if (strip) {
      const counts = { new: 0, investigating: 0, escalated: 0, resolved: 0, closed: 0 };
      list.forEach((i) => { if (Object.hasOwn(counts, i.status)) counts[i.status] += 1; });
      strip.innerHTML = [
        ['New', counts.new, 'accent-amber'],
        ['Investigating', counts.investigating, 'accent-blue'],
        ['Escalated', counts.escalated, 'accent-red'],
        ['Resolved', counts.resolved, 'accent-green'],
        ['Closed', counts.closed, 'accent-cyan']
      ].map(([label, val, accent]) => `<article class="kpi-card ${accent}"><div class="kpi-top"><span>${label}</span></div><strong class="kpi-value">${val}</strong></article>`).join('');
    }

    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No security incidents match this filter.</td></tr>';
      return;
    }

    tbody.innerHTML = list.map((i) => `
      <tr>
        <td class="mono">#${Number(i.incident_id)}</td>
        <td>${sevBadge(i.severity)}</td>
        <td><strong>${esc(i.title)}</strong>${i.related_alert_id ? `<br><span class="text-muted mono">Alert #${Number(i.related_alert_id)}</span>` : ''}</td>
        <td>${statusBadge(i.status)}</td>
        <td>${esc(i.assignee_display_name || i.assignee_username || 'Unassigned')}</td>
        <td class="mono">${esc(i.source_ip || '—')}</td>
        <td class="mono">${dateText(i.updated_at)}</td>
        <td><button class="button button-small button-secondary" data-open-incident="${Number(i.incident_id)}" type="button">Manage</button></td>
      </tr>`).join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${esc(err.message)}</td></tr>`;
  }
}

function openCreateIncidentModal() {
  const opOptions = cachedOperators.map((o) => `<option value="${Number(o.admin_id)}">${esc(o.display_name || o.username)} (${esc(o.role)})</option>`).join('');
  openModal({
    eyebrow: 'NEW CASE',
    title: 'Create Security Incident',
    bodyHtml: `
      <div class="stack-form">
        <div><label for="newIncTitle">Incident title</label><input id="newIncTitle" maxlength="140" placeholder="e.g. Brute-force attack against portal admin" required></div>
        <div class="two-fields">
          <div><label for="newIncSev">Severity</label><select id="newIncSev"><option value="critical">Critical</option><option value="high" selected>High</option><option value="medium">Medium</option><option value="low">Low</option></select></div>
          <div><label for="newIncAssign">Assign analyst</label><select id="newIncAssign"><option value="">Unassigned</option>${opOptions}</select></div>
        </div>
        <div><label for="newIncIp">Source IP (optional)</label><input id="newIncIp" maxlength="45" placeholder="e.g. 192.0.2.25"></div>
        <div><label for="newIncDesc">Initial findings / description</label><textarea id="newIncDesc" rows="3" maxlength="2000" placeholder="Scope, affected accounts, and initial observations…"></textarea></div>
      </div>`,
    confirmLabel: 'Open Incident',
    onConfirm: async (close) => {
      const res = await postJson('/api/incidents', {
        title: document.getElementById('newIncTitle').value.trim(),
        severity: document.getElementById('newIncSev').value,
        assignee_admin_id: document.getElementById('newIncAssign').value || null,
        source_ip: document.getElementById('newIncIp').value.trim(),
        description: document.getElementById('newIncDesc').value.trim()
      });
      close();
      toast(res.message || 'Incident created.');
      await Promise.all([fetchIncidents(), refreshTopbarStatus()]);
      if (res.incident_id) openIncidentWorkspace(res.incident_id);
    }
  });
}

async function openIncidentWorkspace(incidentId) {
  const body = openDrawer({
    eyebrow: 'INCIDENT WORKSPACE',
    title: `Incident #${incidentId}`,
    subtitle: 'Status lifecycle, assignment, evidence references, and timeline',
    bodyHtml: '<div class="empty-cell">Loading incident workspace…</div>'
  });
  if (!body) return;

  try {
    const data = await requestJson(`/api/incidents/${incidentId}`);
    const inc = data.incident;
    const ops = data.operators || [];
    const editable = canMutate();

    const opOptions = ops.map((o) => `<option value="${Number(o.admin_id)}" ${Number(inc.assignee_admin_id) === Number(o.admin_id) ? 'selected' : ''}>${esc(o.display_name || o.username)} (${esc(o.role)})</option>`).join('');
    const statusOptions = ['new', 'investigating', 'escalated', 'resolved', 'closed']
      .map((s) => `<option value="${s}" ${inc.status === s ? 'selected' : ''}>${s.toUpperCase()}</option>`).join('');
    const sevOptions = ['critical', 'high', 'medium', 'low']
      .map((s) => `<option value="${s}" ${inc.severity === s ? 'selected' : ''}>${s.toUpperCase()}</option>`).join('');

    body.innerHTML = `
      <div class="kv-grid">
        <div class="kv-box"><span>Case Status</span><strong>${statusBadge(inc.status)} ${sevBadge(inc.severity)}</strong></div>
        <div class="kv-box"><span>Created (UTC)</span><strong class="mono">${dateText(inc.created_at, true)}</strong></div>
        <div class="kv-box"><span>Source IP</span><strong class="mono">${esc(inc.source_ip || 'Not specified')}</strong></div>
        <div class="kv-box"><span>Created By</span><strong>${esc(inc.created_by_username || 'System')}</strong></div>
      </div>

      ${inc.description ? `<div class="notice notice-info mb-16"><strong>Description:</strong> ${esc(inc.description)}</div>` : ''}

      <form id="incUpdateForm" class="stack-form mb-16">
        <div class="three-fields">
          <div><label for="wsStatus">Status</label><select id="wsStatus" ${editable ? '' : 'disabled'}>${statusOptions}</select></div>
          <div><label for="wsSev">Severity</label><select id="wsSev" ${editable ? '' : 'disabled'}>${sevOptions}</select></div>
          <div><label for="wsAssignee">Assignee</label><select id="wsAssignee" ${editable ? '' : 'disabled'}><option value="">Unassigned</option>${opOptions}</select></div>
        </div>
        <div>
          <label for="wsResolution">Resolution note (required to resolve or close)</label>
          <textarea id="wsResolution" rows="2" maxlength="2000" placeholder="Root cause, containment action, and outcome…" ${editable ? '' : 'disabled'}>${esc(inc.resolution_note || '')}</textarea>
        </div>
        ${editable ? '<button class="button button-primary" type="submit">Save Incident Changes</button>' : ''}
      </form>

      <h3>Evidence References (${data.links.length})</h3>
      <div class="timeline-list mb-12">
        ${data.links.length ? data.links.map((l) => `
          <div class="timeline-item kind-evidence">
            <div class="timeline-meta"><span>Evidence Link #${Number(l.link_id)}</span><span class="mono">${dateText(l.created_at)}</span></div>
            <div class="mono">${l.alert_id ? `Alert #${Number(l.alert_id)}` : ''} ${l.event_id ? `Event #${Number(l.event_id)} (${esc(l.event_user || '')} · ${esc(l.outcome || '')})` : ''}</div>
          </div>`).join('') : '<p class="muted">No events or alerts linked yet.</p>'}
      </div>

      ${editable ? `
        <form id="incLinkForm" class="two-fields mb-16">
          <input id="linkEventId" type="number" min="1" placeholder="Event ID (optional)">
          <div class="action-group">
            <input id="linkAlertId" type="number" min="1" placeholder="Alert ID (optional)">
            <button class="button button-secondary" type="submit">Link Evidence</button>
          </div>
        </form>` : ''}

      <h3>Investigation Timeline &amp; Notes (${data.notes.length})</h3>
      <div class="timeline-list mb-12">
        ${data.notes.map((n) => `
          <div class="timeline-item kind-${esc(n.kind)}">
            <div class="timeline-meta"><span><strong>${esc(n.username || 'System')}</strong> · ${esc(n.kind)}</span><span class="mono">${dateText(n.created_at, true)}</span></div>
            <div>${esc(n.body)}</div>
          </div>`).join('')}
      </div>

      ${editable ? `
        <form id="incNoteForm" class="stack-form">
          <div><label for="incNoteBody">Add investigation note</label><textarea id="incNoteBody" rows="2" maxlength="2000" placeholder="Record analyst observations, containment steps, or IOCs…" required></textarea></div>
          <button class="button button-secondary" type="submit">Append Note</button>
        </form>` : ''}`;

    document.getElementById('incUpdateForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await patchJson(`/api/incidents/${incidentId}`, {
          status: document.getElementById('wsStatus').value,
          severity: document.getElementById('wsSev').value,
          assignee_admin_id: document.getElementById('wsAssignee').value || null,
          resolution_note: document.getElementById('wsResolution').value.trim()
        });
        toast(res.message);
        await Promise.all([fetchIncidents(), refreshTopbarStatus(), openIncidentWorkspace(incidentId)]);
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('incLinkForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const eventId = document.getElementById('linkEventId').value.trim();
      const alertId = document.getElementById('linkAlertId').value.trim();
      try {
        const res = await postJson(`/api/incidents/${incidentId}/links`, {
          event_id: eventId ? Number(eventId) : undefined,
          alert_id: alertId ? Number(alertId) : undefined
        });
        toast(res.message);
        openIncidentWorkspace(incidentId);
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('incNoteForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await postJson(`/api/incidents/${incidentId}/notes`, {
          body: document.getElementById('incNoteBody').value.trim()
        });
        toast(res.message);
        openIncidentWorkspace(incidentId);
      } catch (err) {
        toast(err.message, true);
      }
    });
  } catch (err) {
    body.innerHTML = `<div class="notice notice-error">${esc(err.message)}</div>`;
  }
}
