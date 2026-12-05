import { requestJson } from '../api.js';
import { esc, dateText, toast } from '../ui.js';

export async function loadSystem() {
  const root = document.getElementById('view-system');
  if (!root) return;

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">PLATFORM DIAGNOSTICS &amp; AUDIT TRAIL</p>
          <h1>System Health</h1>
          <p class="muted">Live process runtime, SQLite integrity diagnostics, data origin inventory, and security audit log.</p>
        </div>
        <div class="heading-actions">
          <button class="button button-secondary" id="sysRefreshBtn" type="button">↻ Refresh Diagnostics</button>
        </div>
      </div>

      <div class="kpi-grid-4" id="sysKpis"></div>

      <div class="settings-grid mb-16">
        <article class="panel" id="sysDiagPanel">Loading diagnostics…</article>
        <article class="panel" id="sysBreakdownPanel">Loading inventory…</article>
      </div>

      <article class="panel table-panel">
        <div class="panel-heading"><div><h2>Security Audit Log</h2><p class="muted">Recent operator authentication, triage, blocklist, and configuration actions</p></div></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Audit ID</th><th>Timestamp (UTC)</th><th>Operator</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
            <tbody id="sysAuditRows"><tr><td colspan="6" class="empty-cell">Loading audit trail…</td></tr></tbody>
          </table>
        </div>
      </article>`;

    document.getElementById('sysRefreshBtn')?.addEventListener('click', fetchSystem);
    root.dataset.rendered = '1';
  }

  await fetchSystem();
}

async function fetchSystem() {
  try {
    const data = await requestJson('/api/system');
    const db = data.database || {};
    const proc = data.process || {};
    const counts = data.counts || {};

    const kpis = document.getElementById('sysKpis');
    if (kpis) {
      kpis.innerHTML = `
        <article class="kpi-card ${data.status === 'operational' ? 'accent-green' : 'accent-red'}"><div class="kpi-top"><span>Platform Status</span></div><strong class="kpi-value">${esc(String(data.status).toUpperCase())}</strong><span class="kpi-sub">SQLite quick_check: ${esc(db.quick_check)}</span></article>
        <article class="kpi-card accent-cyan"><div class="kpi-top"><span>Database Size</span></div><strong class="kpi-value">${Math.round((db.bytes || 0) / 1024)} KB</strong><span class="kpi-sub">Journal: ${esc(db.journal_mode)}</span></article>
        <article class="kpi-card accent-blue"><div class="kpi-top"><span>Server Uptime</span></div><strong class="kpi-value">${proc.uptime_seconds ?? 0}s</strong><span class="kpi-sub">Node ${esc(proc.node)}</span></article>
        <article class="kpi-card accent-amber"><div class="kpi-top"><span>Stored Records</span></div><strong class="kpi-value">${counts.events ?? 0}</strong><span class="kpi-sub">${counts.alerts ?? 0} alerts · ${counts.incidents ?? 0} incidents</span></article>`;
    }

    const diag = document.getElementById('sysDiagPanel');
    if (diag) {
      diag.innerHTML = `
        <h2>Runtime &amp; Storage Diagnostics</h2>
        <div class="kv-grid mt-12">
          <div class="kv-box"><span>SQLite File</span><strong class="mono">${esc(db.file_name)}</strong></div>
          <div class="kv-box"><span>Foreign Keys</span><strong class="mono">${db.foreign_keys ? 'ENABLED' : 'DISABLED'}</strong></div>
          <div class="kv-box"><span>Listening Endpoint</span><strong class="mono">${esc(proc.host)}:${esc(proc.port)}</strong></div>
          <div class="kv-box"><span>Session Store</span><strong class="mono">${esc(data.session_store)}</strong></div>
          <div class="kv-box"><span>Analyzer Rule</span><strong class="mono">${data.analyzer?.threshold} fails / ${data.analyzer?.window_minutes}m</strong></div>
          <div class="kv-box"><span>Last Analyzer Run</span><strong class="mono">${data.analyzer?.last_analyzer_run_utc ? dateText(data.analyzer.last_analyzer_run_utc, true) : 'Not run yet'}</strong></div>
        </div>
        <div class="notice notice-info">
          ${(data.notes || []).map((n) => `<div>• ${esc(n)}</div>`).join('')}
        </div>`;
    }

    const brk = document.getElementById('sysBreakdownPanel');
    if (brk) {
      brk.innerHTML = `
        <h2>Telemetry Sources &amp; Operator Roles</h2>
        <div class="kv-grid mt-12">
          ${(data.sources || []).map((s) => `<div class="kv-box"><span>Event Source: ${esc(s.source)}</span><strong class="mono">${s.total} rows</strong></div>`).join('') || '<div class="kv-box"><span>Events</span><strong>0</strong></div>'}
          ${(data.roles || []).map((r) => `<div class="kv-box"><span>Role: ${esc(r.role)}</span><strong class="mono">${r.total} accounts</strong></div>`).join('')}
        </div>
        <div class="kv-grid">
          <div class="kv-box"><span>Open Alerts</span><strong class="mono">${counts.open_alerts ?? 0}</strong></div>
          <div class="kv-box"><span>Active IP Blocks</span><strong class="mono">${counts.blocked ?? 0}</strong></div>
        </div>`;
    }

    const auditBody = document.getElementById('sysAuditRows');
    if (auditBody) {
      const act = data.activity || [];
      auditBody.innerHTML = act.length
        ? act.map((a) => `<tr><td class="mono">#${Number(a.audit_id)}</td><td class="mono">${dateText(a.created_at, true)}</td><td>${esc(a.username || 'Anonymous')}</td><td class="mono text-cyan">${esc(a.action)}</td><td class="mono">${esc(a.target || '—')}</td><td class="muted">${esc(a.detail || '—')}</td></tr>`).join('')
        : '<tr><td colspan="6" class="empty-cell">No audit log events recorded yet.</td></tr>';
    }
  } catch (err) {
    toast(err.message, true);
  }
}
