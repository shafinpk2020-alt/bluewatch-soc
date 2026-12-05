import { requestJson, postJson } from '../api.js';
import { canMutate, consumePendingTarget } from '../store.js';
import { esc, dateText, sevBadge, statusBadge, outcomeBadge, originBadge, toast, openModal, openDrawer } from '../ui.js';
import { refreshTopbarStatus } from '../app.js';

export async function loadAlerts() {
  const root = document.getElementById('view-alerts');
  if (!root) return;

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">ALERT TRIAGE &amp; NOTIFICATION CENTER</p>
          <h1>Alerts &amp; Notifications</h1>
          <p class="muted">Investigate, acknowledge, escalate to incidents, and resolve Python analyzer detections.</p>
        </div>
        <div class="heading-actions">
          ${canMutate() ? '<button class="button button-primary" id="alertRunScanBtn" type="button">⌖ Run Detection Scan</button>' : ''}
        </div>
      </div>

      <div class="kpi-grid-4" id="alertKpis"></div>

      <article class="panel table-panel mb-16">
        <div class="filters-row">
          <div class="search-box">
            <span aria-hidden="true">⌕</span>
            <input id="alSearch" type="search" maxlength="100" placeholder="Search username or IP…">
          </div>
          <select id="alBandFilter" aria-label="Filter by severity">
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select id="alStatusFilter" aria-label="Filter by status">
            <option value="">All statuses</option>
            <option value="new">New</option>
            <option value="reviewing">Acknowledged (Reviewing)</option>
            <option value="resolved">Resolved</option>
          </select>
          <button id="alApplyBtn" class="button button-secondary" type="button">Filter</button>
        </div>

        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>ID</th><th>Severity</th><th>Target Account</th><th>Source IP</th><th>Failures</th><th>First → Last Seen (UTC)</th><th>Status</th><th>Actions</th></tr>
            </thead>
            <tbody id="alRows"><tr><td colspan="8" class="empty-cell">Loading alerts…</td></tr></tbody>
          </table>
        </div>
      </article>

      <div class="notice notice-info">
        <strong>Severity Banding:</strong> Stored alerts use <span class="mono">low</span> (1× threshold), <span class="mono">medium</span> (2× threshold), and <span class="mono">high</span> (3× threshold). Display band <span class="mono">critical</span> highlights stored <span class="mono">high</span> alerts with ≥15 failures.
      </div>`;

    document.getElementById('alApplyBtn')?.addEventListener('click', fetchAlerts);
    document.getElementById('alSearch')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') fetchAlerts(); });
    document.getElementById('alBandFilter')?.addEventListener('change', fetchAlerts);
    document.getElementById('alStatusFilter')?.addEventListener('change', fetchAlerts);

    document.getElementById('alertRunScanBtn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const res = await postJson('/api/threats/scan', {});
        toast(res.message);
        await Promise.all([fetchAlerts(), refreshTopbarStatus()]);
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('alRows')?.addEventListener('click', async (e) => {
      const inv = e.target.closest('[data-inv-alert]');
      const ack = e.target.closest('[data-ack-alert]');
      const resBtn = e.target.closest('[data-resolve-alert]');
      const reopen = e.target.closest('[data-reopen-alert]');
      if (inv) inspectAlert(Number(inv.dataset.invAlert));
      else if (ack) updateAlertStatus(Number(ack.dataset.ackAlert), 'reviewing');
      else if (reopen) updateAlertStatus(Number(reopen.dataset.reopenAlert), 'new');
      else if (resBtn) openResolveModal(Number(resBtn.dataset.resolveAlert));
    });

    root.dataset.rendered = '1';
  }

  await fetchAlerts();

  const pendingAlertId = consumePendingTarget('alertId');
  if (pendingAlertId) inspectAlert(pendingAlertId);
}

async function fetchAlerts() {
  const tbody = document.getElementById('alRows');
  const kpis = document.getElementById('alertKpis');
  if (!tbody) return;

  const params = new URLSearchParams({
    q: document.getElementById('alSearch')?.value.trim() || '',
    band: document.getElementById('alBandFilter')?.value || '',
    status: document.getElementById('alStatusFilter')?.value || ''
  });

  try {
    const data = await requestJson(`/api/alerts?${params}`);
    const list = data.alerts || [];

    if (kpis) {
      const counts = { critical: 0, high: 0, medium: 0, low: 0 };
      list.forEach((a) => { if (Object.hasOwn(counts, a.display_band)) counts[a.display_band] += 1; });
      kpis.innerHTML = `
        <article class="kpi-card accent-red"><div class="kpi-top"><span>Critical Alerts</span></div><strong class="kpi-value">${counts.critical}</strong><span class="kpi-sub">≥${data.critical_failures || 15} failures</span></article>
        <article class="kpi-card accent-orange"><div class="kpi-top"><span>High Alerts</span></div><strong class="kpi-value">${counts.high}</strong><span class="kpi-sub">3× threshold bursts</span></article>
        <article class="kpi-card accent-amber"><div class="kpi-top"><span>Medium Alerts</span></div><strong class="kpi-value">${counts.medium}</strong><span class="kpi-sub">2× threshold bursts</span></article>
        <article class="kpi-card accent-cyan"><div class="kpi-top"><span>Low Alerts</span></div><strong class="kpi-value">${counts.low}</strong><span class="kpi-sub">1× threshold bursts</span></article>`;
    }

    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No alerts match this filter. Run the Python analyzer if new failed login bursts were recorded.</td></tr>';
      return;
    }

    const editable = canMutate();
    tbody.innerHTML = list.map((a) => `
      <tr>
        <td class="mono">#${Number(a.alert_id)}</td>
        <td>${sevBadge(a.display_band)}</td>
        <td><strong class="mono">${esc(a.username)}</strong><br><span class="text-muted">Repeated failed logins</span></td>
        <td class="mono">${esc(a.source_ip)}</td>
        <td class="mono text-strong">${Number(a.failure_count)}</td>
        <td class="mono">${dateText(a.first_seen_utc)}<br><span class="text-muted">→ ${dateText(a.last_seen_utc)}</span></td>
        <td>${statusBadge(a.status)}${a.resolution_note ? `<br><span class="text-muted">${esc(a.resolution_note)}</span>` : ''}</td>
        <td>
          <div class="action-group">
            <button class="button button-small button-secondary" data-inv-alert="${Number(a.alert_id)}" type="button">Investigate</button>
            ${editable && a.status === 'new' ? `<button class="button button-small button-secondary" data-ack-alert="${Number(a.alert_id)}" type="button">Acknowledge</button>` : ''}
            ${editable && a.status === 'reviewing' ? `<button class="button button-small button-secondary" data-reopen-alert="${Number(a.alert_id)}" type="button">Mark New</button>` : ''}
            ${editable && a.status !== 'resolved' ? `<button class="button button-small button-primary" data-resolve-alert="${Number(a.alert_id)}" type="button">Resolve</button>` : ''}
          </div>
        </td>
      </tr>`).join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${esc(err.message)}</td></tr>`;
  }
}

async function updateAlertStatus(alertId, status) {
  try {
    await postJson(`/api/alerts/${alertId}/status`, { status });
    toast(`Alert #${alertId} status updated.`);
    await Promise.all([fetchAlerts(), refreshTopbarStatus()]);
  } catch (err) {
    toast(err.message, true);
  }
}

function openResolveModal(alertId, onDone) {
  openModal({
    eyebrow: 'ALERT RESOLUTION',
    title: `Resolve Alert #${alertId}`,
    subtitle: 'Document investigation findings before closing this alert.',
    bodyHtml: `
      <div class="stack-form">
        <div>
          <label for="alResNote">Resolution note (4-250 characters)</label>
          <textarea id="alResNote" rows="3" maxlength="250" placeholder="e.g. Verified demo burst, blocked source IP, or confirmed benign activity" required></textarea>
        </div>
      </div>`,
    confirmLabel: 'Resolve Alert',
    onConfirm: async (close) => {
      const res = await postJson(`/api/alerts/${alertId}/status`, {
        status: 'resolved',
        resolution_note: document.getElementById('alResNote').value.trim()
      });
      close();
      toast(res.message || 'Alert resolved.');
      await Promise.all([fetchAlerts(), refreshTopbarStatus()]);
      if (onDone) onDone();
    }
  });
}

async function inspectAlert(alertId) {
  const body = openDrawer({
    eyebrow: 'ALERT INVESTIGATION',
    title: `Alert #${alertId}`,
    subtitle: 'Correlated failed login events and response actions',
    bodyHtml: '<div class="empty-cell">Loading alert details…</div>'
  });
  if (!body) return;

  try {
    const data = await requestJson(`/api/alerts/${alertId}`);
    const a = data.alert;
    const editable = canMutate();
    body.innerHTML = `
      <div class="kv-grid">
        <div class="kv-box"><span>Display Severity</span><strong>${sevBadge(a.display_band)} (stored: ${esc(a.severity)})</strong></div>
        <div class="kv-box"><span>Workflow Status</span><strong>${statusBadge(a.status)}</strong></div>
        <div class="kv-box"><span>Target Username</span><strong class="mono">${esc(a.username)}</strong></div>
        <div class="kv-box"><span>Source IP</span><strong class="mono">${esc(a.source_ip)}</strong></div>
        <div class="kv-box"><span>Failure Burst</span><strong class="mono">${a.failure_count} failed attempts</strong></div>
        <div class="kv-box"><span>Window (UTC)</span><strong class="mono">${dateText(a.first_seen_utc)} → ${dateText(a.last_seen_utc)}</strong></div>
      </div>

      ${a.resolution_note ? `<div class="notice notice-info mb-16"><strong>Resolution Note:</strong> ${esc(a.resolution_note)}</div>` : ''}
      ${data.incident ? `<div class="notice notice-warn mb-16"><strong>Linked Incident:</strong> #${Number(data.incident.incident_id)} ${esc(data.incident.title)} (${esc(data.incident.status)})</div>` : ''}

      ${editable ? `
        <div class="action-group mb-16">
          ${a.status === 'new' ? '<button class="button button-secondary" id="drwAckAlert" type="button">Acknowledge</button>' : ''}
          ${a.status !== 'resolved' ? '<button class="button button-primary" id="drwResAlert" type="button">Resolve Alert</button>' : ''}
          ${!data.incident ? '<button class="button button-danger" id="drwEscalateAlert" type="button">⚑ Escalate to Incident</button>' : ''}
        </div>` : ''}

      <h3>Burst Events (${data.events.length})</h3>
      ${data.events.length ? `
        <div class="table-scroll">
          <table>
            <thead><tr><th>ID</th><th>Time (UTC)</th><th>Outcome</th><th>Origin</th></tr></thead>
            <tbody>
              ${data.events.map((ev) => `<tr><td class="mono">#${Number(ev.event_id)}</td><td class="mono">${dateText(ev.event_time, true)}</td><td>${outcomeBadge(ev.outcome)}</td><td>${originBadge(ev.source)}</td></tr>`).join('')}
            </tbody>
          </table>
        </div>` : '<p class="muted">No matching events found in window.</p>'}`;

    document.getElementById('drwAckAlert')?.addEventListener('click', async () => {
      await updateAlertStatus(alertId, 'reviewing');
      inspectAlert(alertId);
    });
    document.getElementById('drwResAlert')?.addEventListener('click', () => {
      openResolveModal(alertId, () => inspectAlert(alertId));
    });
    document.getElementById('drwEscalateAlert')?.addEventListener('click', async () => {
      try {
        const res = await postJson('/api/incidents', { alert_id: alertId });
        toast(res.message || 'Incident created from alert.');
        await Promise.all([refreshTopbarStatus(), inspectAlert(alertId)]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  } catch (err) {
    body.innerHTML = `<div class="notice notice-error">${esc(err.message)}</div>`;
  }
}
