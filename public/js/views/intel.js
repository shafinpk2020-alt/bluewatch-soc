import { requestJson, postJson } from '../api.js';
import { canMutate, consumePendingTarget } from '../store.js';
import { esc, dateText, sevBadge, statusBadge, outcomeBadge, toast, openModal, openDrawer } from '../ui.js';
import { refreshTopbarStatus } from '../app.js';

export async function loadIntel() {
  const root = document.getElementById('view-intel');
  if (!root) return;

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">IP REPUTATION, CONTEXT &amp; BLOCKLIST</p>
          <h1>IP Intelligence</h1>
          <p class="muted">Inspect observed source IPs, local blocklist entries, and RFC/network scope classification.</p>
        </div>
        <div class="heading-actions">
          ${canMutate() ? '<button class="button button-danger" id="intelBlockBtn" type="button">◎ Block IP Address</button>' : ''}
        </div>
      </div>

      <div id="intelNotice" class="notice notice-warn mb-16">
        <strong>External Feed Status: Unavailable.</strong> No external geolocation or IP reputation provider is connected. Range classification below is computed deterministically (e.g., RFC 5737 documentation, loopback, RFC 1918 private).
      </div>

      <div class="kpi-grid-4" id="intelKpis"></div>

      <article class="panel table-panel mb-16">
        <div class="panel-heading">
          <div><h2>Observed Source IP Inventory</h2><p class="muted">All IP addresses recorded in local SQLite telemetry</p></div>
          <div class="search-box"><span aria-hidden="true">⌕</span><input id="intelSearch" type="search" placeholder="Filter by IP address…"></div>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>Source IP</th><th>Failures</th><th>Successes</th><th>Accounts</th><th>Open Alerts</th><th>Local Block</th><th>Geo / Range Context</th><th>Actions</th></tr>
            </thead>
            <tbody id="intelIpRows"><tr><td colspan="8" class="empty-cell">Loading IP intelligence…</td></tr></tbody>
          </table>
        </div>
      </article>

      <article class="panel table-panel">
        <div class="panel-heading">
          <div><h2>Blocked IP Management</h2><p class="muted">Local console blocklist (stored in SQLite; does not modify OS firewall rules)</p></div>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>IP Address</th><th>Status</th><th>Reason</th><th>Blocked By</th><th>Updated (UTC)</th><th>Action</th></tr>
            </thead>
            <tbody id="intelBlockRows"><tr><td colspan="6" class="empty-cell">Loading blocklist…</td></tr></tbody>
          </table>
        </div>
      </article>`;

    document.getElementById('intelSearch')?.addEventListener('input', () => renderIpRows());
    document.getElementById('intelBlockBtn')?.addEventListener('click', () => openBlockModal(''));

    document.getElementById('intelIpRows')?.addEventListener('click', (e) => {
      const inv = e.target.closest('[data-intel-inspect]');
      const blk = e.target.closest('[data-intel-block]');
      const unblk = e.target.closest('[data-intel-unblock]');
      if (inv) inspectIp(inv.dataset.intelInspect);
      else if (blk) openBlockModal(blk.dataset.intelBlock);
      else if (unblk) unblockIp(unblk.dataset.intelUnblock);
    });

    document.getElementById('intelBlockRows')?.addEventListener('click', (e) => {
      const unblk = e.target.closest('[data-intel-unblock]');
      const blk = e.target.closest('[data-intel-block]');
      if (unblk) unblockIp(unblk.dataset.intelUnblock);
      else if (blk) openBlockModal(blk.dataset.intelBlock);
    });

    root.dataset.rendered = '1';
  }

  await fetchIntel();

  const pendingIp = consumePendingTarget('ip');
  if (pendingIp) inspectIp(pendingIp);
}

let cachedAddresses = [];

async function fetchIntel() {
  try {
    const data = await requestJson('/api/intel');
    cachedAddresses = data.addresses || [];
    const blocks = data.blocks || [];
    const activeBlocks = blocks.filter((b) => Number(b.active) === 1);
    const suspiciousCount = cachedAddresses.filter((a) => a.failures >= 5 || a.open_alerts > 0).length;

    const kpis = document.getElementById('intelKpis');
    if (kpis) {
      kpis.innerHTML = `
        <article class="kpi-card accent-cyan"><div class="kpi-top"><span>Observed IPs</span></div><strong class="kpi-value">${cachedAddresses.length}</strong><span class="kpi-sub">Distinct sources</span></article>
        <article class="kpi-card accent-orange"><div class="kpi-top"><span>Suspicious IPs</span></div><strong class="kpi-value">${suspiciousCount}</strong><span class="kpi-sub">≥5 failures or open alert</span></article>
        <article class="kpi-card accent-red"><div class="kpi-top"><span>Active Blocks</span></div><strong class="kpi-value">${activeBlocks.length}</strong><span class="kpi-sub">Console blocklist</span></article>
        <article class="kpi-card accent-amber"><div class="kpi-top"><span>External Reputation</span></div><strong class="kpi-value">OFFLINE</strong><span class="kpi-sub">No external feed connected</span></article>`;
    }

    renderIpRows();

    const blockBody = document.getElementById('intelBlockRows');
    if (blockBody) {
      if (!blocks.length) {
        blockBody.innerHTML = '<tr><td colspan="6" class="empty-cell">No blocked IP records yet.</td></tr>';
      } else {
        blockBody.innerHTML = blocks.map((b) => `
          <tr>
            <td class="mono text-strong">${esc(b.source_ip)}</td>
            <td>${Number(b.active) === 1 ? '<span class="badge sev-critical">Active Block</span>' : '<span class="badge sev-info">Lifted</span>'}</td>
            <td>${esc(b.reason)}</td>
            <td>${esc(b.blocked_by || 'System')}</td>
            <td class="mono">${dateText(b.updated_at, true)}</td>
            <td>
              ${canMutate() ? (Number(b.active) === 1
                ? `<button class="button button-small button-secondary" data-intel-unblock="${esc(b.source_ip)}" type="button">Unblock</button>`
                : `<button class="button button-small button-danger" data-intel-block="${esc(b.source_ip)}" type="button">Re-block</button>`) : '<span class="muted">Read-only</span>'}
            </td>
          </tr>`).join('');
      }
    }
  } catch (err) {
    toast(err.message, true);
  }
}

function renderIpRows() {
  const body = document.getElementById('intelIpRows');
  if (!body) return;
  const q = document.getElementById('intelSearch')?.value.trim().toLowerCase() || '';
  const rows = q ? cachedAddresses.filter((r) => r.source_ip.toLowerCase().includes(q)) : cachedAddresses;
  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="8" class="empty-cell">No matching IP addresses found.</td></tr>';
    return;
  }
  body.innerHTML = rows.map((r) => `
    <tr>
      <td class="mono text-strong">${esc(r.source_ip)}</td>
      <td class="mono ${r.failures >= 5 ? 'text-red' : ''}">${r.failures}</td>
      <td class="mono text-green">${r.successes}</td>
      <td class="mono">${r.accounts}</td>
      <td class="mono">${r.open_alerts}</td>
      <td>${r.local_block === 'blocked' ? '<span class="badge sev-critical">Blocked</span>' : '<span class="badge sev-info">Not Blocked</span>'}</td>
      <td class="muted">${esc(r.geo?.note)}</td>
      <td class="action-group">
        <button class="button button-small button-secondary" data-intel-inspect="${esc(r.source_ip)}" type="button">Inspect</button>
        ${canMutate() ? (r.local_block === 'blocked'
          ? `<button class="button button-small button-secondary" data-intel-unblock="${esc(r.source_ip)}" type="button">Unblock</button>`
          : `<button class="button button-small button-danger" data-intel-block="${esc(r.source_ip)}" type="button">Block</button>`) : ''}
      </td>
    </tr>`).join('');
}

async function inspectIp(ip) {
  const body = openDrawer({
    eyebrow: 'IP INTELLIGENCE DOSSIER',
    title: ip,
    subtitle: 'Local telemetry, alerts, incidents, and block status',
    bodyHtml: '<div class="empty-cell">Loading IP profile…</div>'
  });
  if (!body) return;
  try {
    const data = await requestJson(`/api/intel/${encodeURIComponent(ip)}`);
    const s = data.summary || {};
    body.innerHTML = `
      <div class="kv-grid">
        <div class="kv-box"><span>Total Events</span><strong class="mono">${s.events} (${s.failures} fail / ${s.successes} ok)</strong></div>
        <div class="kv-box"><span>Distinct Usernames</span><strong class="mono">${s.accounts}</strong></div>
        <div class="kv-box"><span>First / Last Seen</span><strong class="mono">${dateText(s.first_seen)} → ${dateText(s.last_seen)}</strong></div>
        <div class="kv-box"><span>External Reputation</span><strong class="muted">Unavailable (local only)</strong></div>
      </div>
      <div class="notice notice-info mb-16"><strong>Address Classification:</strong> ${esc(data.geo?.note)}</div>

      ${canMutate() ? `
        <div class="action-group mb-16">
          ${data.block?.active ? `<button class="button button-secondary" id="drawerUnblockIp" type="button">Lift Local Block</button>` : `<button class="button button-danger" id="drawerBlockIp" type="button">◎ Block IP in Console</button>`}
        </div>` : ''}

      <h3>Associated Alerts (${data.alerts.length})</h3>
      ${data.alerts.length ? `<div class="timeline-list mb-16">${data.alerts.map((a) => `<div class="timeline-item">${sevBadge(a.severity)} ${statusBadge(a.status)} · <strong class="mono">${esc(a.username)}</strong> (${a.failure_count} failures)</div>`).join('')}</div>` : '<p class="muted mb-16">No alerts for this IP.</p>'}

      <h3>Recent Events (${data.events.length})</h3>
      ${data.events.length ? `<div class="table-scroll"><table><thead><tr><th>Time (UTC)</th><th>User</th><th>Outcome</th></tr></thead><tbody>${data.events.map((e) => `<tr><td class="mono">${dateText(e.event_time, true)}</td><td class="mono">${esc(e.username)}</td><td>${outcomeBadge(e.outcome)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">No events recorded.</p>'}`;

    document.getElementById('drawerBlockIp')?.addEventListener('click', () => openBlockModal(ip, () => inspectIp(ip)));
    document.getElementById('drawerUnblockIp')?.addEventListener('click', async () => {
      await unblockIp(ip);
      inspectIp(ip);
    });
  } catch (err) {
    body.innerHTML = `<div class="notice notice-error">${esc(err.message)}</div>`;
  }
}

function openBlockModal(prefillIp, onDone) {
  openModal({
    eyebrow: 'LOCAL BLOCKLIST',
    title: 'Block IP Address',
    subtitle: 'Records a local block entry in BlueWatch SQLite (does not alter host firewall).',
    bodyHtml: `
      <div class="stack-form">
        <div><label for="blkIp">IPv4 or IPv6 address</label><input id="blkIp" value="${esc(prefillIp)}" maxlength="45" placeholder="e.g. 192.0.2.25" required></div>
        <div><label for="blkReason">Reason (4-250 characters)</label><input id="blkReason" maxlength="250" placeholder="e.g. Repeated brute-force attempts" required></div>
      </div>`,
    confirmLabel: 'Confirm Block',
    confirmClass: 'button-danger',
    onConfirm: async (close) => {
      const res = await postJson('/api/intel/block', {
        source_ip: document.getElementById('blkIp').value.trim(),
        reason: document.getElementById('blkReason').value.trim()
      });
      close();
      toast(res.message);
      await Promise.all([fetchIntel(), refreshTopbarStatus()]);
      if (onDone) onDone();
    }
  });
}

async function unblockIp(ip) {
  try {
    const res = await postJson('/api/intel/unblock', { source_ip: ip });
    toast(res.message);
    await Promise.all([fetchIntel(), refreshTopbarStatus()]);
  } catch (err) {
    toast(err.message, true);
  }
}
