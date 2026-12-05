import { requestJson, postJson } from '../api.js';
import { canMutate, setPendingTarget } from '../store.js';
import { esc, dateText, sevBadge, statusBadge, originBadge, scoreBar, applyDynamicBars, toast } from '../ui.js';
import { refreshTopbarStatus } from '../app.js';

const state = { hours: 24, tab: 'stored' };

export async function loadThreats() {
  const root = document.getElementById('view-threats');
  if (!root) return;

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">BEHAVIORAL &amp; SLIDING-WINDOW ANALYTICS</p>
          <h1>Threat Detection &amp; Analysis</h1>
          <p class="muted">Distinguishes persisted Python analyzer alerts from real-time SQL pattern previews (brute-force, credential stuffing, unusual success-after-failure).</p>
        </div>
        <div class="heading-actions">
          <select id="threatHours" class="select" aria-label="Analysis window">
            <option value="24" selected>Last 24 Hours</option>
            <option value="168">Last 7 Days</option>
            <option value="720">Last 30 Days</option>
          </select>
          ${canMutate() ? '<button class="button button-primary" id="threatScanBtn" type="button">⌖ Run Python Analyzer</button>' : ''}
        </div>
      </div>

      <div id="threatNotice" class="notice notice-info mb-16">Loading threat detection engine…</div>

      <div class="kpi-grid-4" id="threatKpis"></div>

      <div class="tab-bar" id="threatTabs">
        <button class="tab-btn active" data-tab="stored" type="button">Stored Analyzer Alerts</button>
        <button class="tab-btn" data-tab="bruteforce" type="button">Brute-Force Candidates</button>
        <button class="tab-btn" data-tab="sameip" type="button">Multi-Account Same IP</button>
        <button class="tab-btn" data-tab="unusual" type="button">Unusual Access (Fail + Success)</button>
        <button class="tab-btn" data-tab="ipscores" type="button">IP Threat Scoring</button>
      </div>

      <article class="panel table-panel" id="threatPanel"></article>`;

    document.getElementById('threatHours')?.addEventListener('change', (e) => {
      state.hours = Number(e.target.value);
      fetchThreats();
    });

    document.getElementById('threatTabs')?.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-tab]');
      if (!btn) return;
      state.tab = btn.dataset.tab;
      document.querySelectorAll('#threatTabs .tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === state.tab));
      fetchThreats();
    });

    document.getElementById('threatScanBtn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = 'Running analyzer.py…';
      try {
        const res = await postJson('/api/threats/scan', {});
        toast(res.message || 'Python analyzer run completed.');
        await Promise.all([fetchThreats(), refreshTopbarStatus()]);
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = '⌖ Run Python Analyzer';
      }
    });

    document.getElementById('threatPanel')?.addEventListener('click', (e) => {
      const alertBtn = e.target.closest('[data-open-alert]');
      const ipBtn = e.target.closest('[data-open-ip]');
      if (alertBtn) {
        setPendingTarget('alertId', Number(alertBtn.dataset.openAlert));
        location.hash = '#/alerts';
      } else if (ipBtn) {
        setPendingTarget('ip', ipBtn.dataset.openIp);
        location.hash = '#/intel';
      }
    });

    root.dataset.rendered = '1';
  }

  await fetchThreats();
}

async function fetchThreats() {
  const panel = document.getElementById('threatPanel');
  const kpis = document.getElementById('threatKpis');
  const notice = document.getElementById('threatNotice');
  if (!panel) return;

  try {
    const data = await requestJson(`/api/threats?hours=${state.hours}`);
    if (notice) {
      notice.innerHTML = `<strong>Detection Rule: ${Number(data.rule.threshold)} failures within ${Number(data.rule.window_minutes)} min</strong> · ${esc(data.scoring)} <br><span class="text-muted">${esc(data.preview_note)}</span>`;
    }

    if (kpis) {
      kpis.innerHTML = `
        <article class="kpi-card accent-red"><div class="kpi-top"><span>Stored Alerts</span></div><strong class="kpi-value">${data.stored_alerts.length}</strong><span class="kpi-sub">Verified by Python analyzer</span></article>
        <article class="kpi-card accent-orange"><div class="kpi-top"><span>Brute-Force Patterns</span></div><strong class="kpi-value">${data.groups.length}</strong><span class="kpi-sub">≥${data.rule.threshold} failures (${data.hours}h total)</span></article>
        <article class="kpi-card accent-amber"><div class="kpi-top"><span>Multi-Account IPs</span></div><strong class="kpi-value">${data.same_ip.length}</strong><span class="kpi-sub">≥2 accounts targeted from 1 IP</span></article>
        <article class="kpi-card accent-cyan"><div class="kpi-top"><span>Unusual Access</span></div><strong class="kpi-value">${data.unusual.length}</strong><span class="kpi-sub">Burst failures followed by success</span></article>`;
    }

    if (state.tab === 'stored') {
      panel.innerHTML = `
        <div class="panel-heading"><div><h2>Persisted Alerts (Python Analyzer)</h2><p class="muted">Actual alerts saved in SQLite by sliding-window burst detection</p></div><span class="badge origin-python_analyzer">Python Analyzer</span></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>ID</th><th>Severity</th><th>Target User</th><th>Source IP</th><th>Failures</th><th>Window (UTC)</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              ${data.stored_alerts.length ? data.stored_alerts.map((a) => `
                <tr>
                  <td class="mono">#${Number(a.alert_id)}</td>
                  <td>${sevBadge(a.display_band)}</td>
                  <td class="mono text-strong">${esc(a.username)}</td>
                  <td class="mono">${esc(a.source_ip)}</td>
                  <td class="mono text-strong">${Number(a.failure_count)}</td>
                  <td class="mono">${dateText(a.first_seen_utc)} → ${dateText(a.last_seen_utc)}</td>
                  <td>${statusBadge(a.status)}</td>
                  <td><button class="button button-small button-secondary" data-open-alert="${Number(a.alert_id)}" type="button">Investigate</button></td>
                </tr>`).join('') : '<tr><td colspan="8" class="empty-cell">No stored alerts yet. Click "Run Python Analyzer" after recording failed login bursts.</td></tr>'}
            </tbody>
          </table>
        </div>`;
    } else if (state.tab === 'bruteforce') {
      panel.innerHTML = `
        <div class="panel-heading"><div><h2>Repeated Failure Candidates (${data.hours}h)</h2><p class="muted">Live query preview of (username, source IP) pairs reaching threshold</p></div><span class="badge origin-local_sqlite">SQL Preview</span></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Target User</th><th>Source IP</th><th>Failures</th><th>Threat Score</th><th>First Seen (UTC)</th><th>Last Seen (UTC)</th><th>Address Context</th></tr></thead>
            <tbody>
              ${data.groups.length ? data.groups.map((g) => `
                <tr>
                  <td class="mono text-strong">${esc(g.username)}</td>
                  <td><button class="button button-quiet mono" data-open-ip="${esc(g.source_ip)}" type="button">${esc(g.source_ip)}</button></td>
                  <td class="mono">${g.failure_count}</td>
                  <td>${scoreBar(g.score)}</td>
                  <td class="mono">${dateText(g.first_seen)}</td>
                  <td class="mono">${dateText(g.last_seen)}</td>
                  <td class="muted">${esc(g.address_context)}</td>
                </tr>`).join('') : `<tr><td colspan="7" class="empty-cell">No repeated-failure patterns in the last ${data.hours} hours.</td></tr>`}
            </tbody>
          </table>
        </div>`;
    } else if (state.tab === 'sameip') {
      panel.innerHTML = `
        <div class="panel-heading"><div><h2>Multiple Accounts Targeted from Same IP (${data.hours}h)</h2><p class="muted">Potential credential stuffing or password spraying pattern</p></div><span class="badge origin-local_sqlite">SQL Preview</span></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Source IP</th><th>Distinct Accounts</th><th>Total Attempts</th><th>Failures</th><th>Threat Score</th><th>Address Context</th></tr></thead>
            <tbody>
              ${data.same_ip.length ? data.same_ip.map((r) => `
                <tr>
                  <td><button class="button button-quiet mono" data-open-ip="${esc(r.source_ip)}" type="button">${esc(r.source_ip)}</button></td>
                  <td class="mono text-strong">${r.accounts}</td>
                  <td class="mono">${r.attempts}</td>
                  <td class="mono">${r.failures}</td>
                  <td>${scoreBar(r.score)}</td>
                  <td class="muted">${esc(r.address_context)}</td>
                </tr>`).join('') : `<tr><td colspan="6" class="empty-cell">No multi-account source IPs detected in the last ${data.hours} hours.</td></tr>`}
            </tbody>
          </table>
        </div>`;
    } else if (state.tab === 'unusual') {
      panel.innerHTML = `
        <div class="panel-heading"><div><h2>Unusual Access Patterns (${data.hours}h)</h2><p class="muted">Accounts with threshold failures followed by at least one successful login from the same IP</p></div><span class="badge origin-local_sqlite">SQL Preview</span></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Username</th><th>Source IP</th><th>Failures</th><th>Successes</th><th>Threat Score</th><th>Address Context</th></tr></thead>
            <tbody>
              ${data.unusual.length ? data.unusual.map((u) => `
                <tr>
                  <td class="mono text-strong">${esc(u.username)}</td>
                  <td><button class="button button-quiet mono" data-open-ip="${esc(u.source_ip)}" type="button">${esc(u.source_ip)}</button></td>
                  <td class="mono text-red">${u.failures}</td>
                  <td class="mono text-green">${u.successes}</td>
                  <td>${scoreBar(u.score)}</td>
                  <td class="muted">${esc(u.address_context)}</td>
                </tr>`).join('') : `<tr><td colspan="6" class="empty-cell">No failure-then-success anomalies detected in the last ${data.hours} hours.</td></tr>`}
            </tbody>
          </table>
        </div>`;
    } else {
      panel.innerHTML = `
        <div class="panel-heading"><div><h2>IP-Based Threat Scoring (${data.hours}h)</h2><p class="muted">Per-IP failure volume, targeted accounts, open alerts, and local block status</p></div><span class="badge origin-local_sqlite">SQL Preview</span></div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>Source IP</th><th>Failures</th><th>Successes</th><th>Accounts</th><th>Open Alerts</th><th>Threat Score</th><th>Block Status</th></tr></thead>
            <tbody>
              ${data.ip_threats.length ? data.ip_threats.map((ip) => `
                <tr>
                  <td><button class="button button-quiet mono" data-open-ip="${esc(ip.source_ip)}" type="button">${esc(ip.source_ip)}</button></td>
                  <td class="mono text-strong">${ip.failures}</td>
                  <td class="mono">${ip.successes}</td>
                  <td class="mono">${ip.accounts}</td>
                  <td class="mono">${ip.open_alerts}</td>
                  <td>${scoreBar(ip.score)}</td>
                  <td>${ip.is_blocked ? '<span class="badge sev-critical">Blocked</span>' : '<span class="badge sev-info">Not Blocked</span>'}</td>
                </tr>`).join('') : `<tr><td colspan="7" class="empty-cell">No IP failure activity in the last ${data.hours} hours.</td></tr>`}
            </tbody>
          </table>
        </div>`;
    }

    applyDynamicBars(panel);
  } catch (err) {
    panel.innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  }
}
