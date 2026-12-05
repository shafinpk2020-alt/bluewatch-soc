import { requestJson } from '../api.js';
import { esc, dateText, sevBadge, statusBadge, toast } from '../ui.js';
import { drawGroupedBars } from '../charts.js';

const state = { days: 30 };

export async function loadReports() {
  const root = document.getElementById('view-reports');
  if (!root) return;

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">EXECUTIVE &amp; COMPLIANCE REPORTING</p>
          <h1>Reports &amp; Analytics</h1>
          <p class="muted">Generate daily, weekly, monthly, or quarterly security posture summaries and export CSV/PDF reports.</p>
        </div>
        <div class="heading-actions">
          <select id="repDays" class="select" aria-label="Report period">
            <option value="1">Daily Summary (Last 24h)</option>
            <option value="7">Weekly Report (Last 7 Days)</option>
            <option value="30" selected>Monthly Report (Last 30 Days)</option>
            <option value="90">Quarterly Report (Last 90 Days)</option>
          </select>
        </div>
      </div>

      <div class="kpi-grid" id="repKpis"></div>

      <div class="report-grid">
        <article class="panel report-export-card">
          <div>
            <div class="panel-heading">
              <div><h2>Security Summary &amp; Login Activity</h2><p class="muted">Executive counts, authentication breakdown, and top sources</p></div>
            </div>
            <div class="chart-wrap"><canvas id="chartRepDaily"></canvas></div>
          </div>
          <div class="action-group mt-12">
            <a id="dlSummaryPdf" class="button button-primary" href="/export.pdf?days=30&amp;dataset=summary">Download Summary PDF</a>
            <a id="dlSummaryCsv" class="button button-secondary" href="/export.csv?days=30&amp;dataset=summary">Summary CSV</a>
            <a id="dlLoginsPdf" class="button button-secondary" href="/export.pdf?days=30&amp;dataset=logins">Login Activity PDF</a>
            <a id="dlEventsCsv" class="button button-secondary" href="/export.csv?days=30&amp;dataset=events">Events CSV</a>
          </div>
        </article>

        <article class="panel report-export-card">
          <div>
            <div class="panel-heading">
              <div><h2>Threat Detection &amp; Incident Reports</h2><p class="muted">Stored analyzer findings and incident investigation summaries</p></div>
            </div>
            <div class="table-scroll">
              <table>
                <thead><tr><th>Top Source IP</th><th>Failures</th><th>Targeted Accounts</th><th>Range Context</th></tr></thead>
                <tbody id="repTopSources"><tr><td colspan="4" class="empty-cell">Loading…</td></tr></tbody>
              </table>
            </div>
          </div>
          <div class="action-group mt-12">
            <a id="dlThreatsPdf" class="button button-primary" href="/export.pdf?days=30&amp;dataset=threats">Threat Detection PDF</a>
            <a id="dlAlertsCsv" class="button button-secondary" href="/export.csv?days=30&amp;dataset=alerts">Alerts CSV</a>
            <a id="dlIncidentsPdf" class="button button-secondary" href="/export.pdf?days=30&amp;dataset=incidents">Incidents PDF</a>
            <a id="dlIncidentsCsv" class="button button-secondary" href="/export.csv?days=30&amp;dataset=incidents">Incidents CSV</a>
          </div>
        </article>
      </div>

      <div class="charts-grid-2">
        <article class="panel table-panel">
          <div class="panel-heading"><div><h2>Recent Alerts in Period</h2><p class="muted">Up to 20 alerts created in selected window</p></div></div>
          <div class="table-scroll">
            <table>
              <thead><tr><th>ID</th><th>Severity</th><th>User</th><th>IP</th><th>Failures</th><th>Status</th></tr></thead>
              <tbody id="repAlertRows"><tr><td colspan="6" class="empty-cell">Loading…</td></tr></tbody>
            </table>
          </div>
        </article>

        <article class="panel table-panel">
          <div class="panel-heading"><div><h2>Recent Incidents in Period</h2><p class="muted">Up to 20 incidents opened in selected window</p></div></div>
          <div class="table-scroll">
            <table>
              <thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Status</th><th>Updated</th></tr></thead>
              <tbody id="repIncRows"><tr><td colspan="5" class="empty-cell">Loading…</td></tr></tbody>
            </table>
          </div>
        </article>
      </div>`;

    document.getElementById('repDays')?.addEventListener('change', (e) => {
      state.days = Number(e.target.value);
      fetchReport();
    });

    root.dataset.rendered = '1';
  }

  await fetchReport();
}

async function fetchReport() {
  try {
    const data = await requestJson(`/api/reports?days=${state.days}`);
    const d = data.days;

    document.getElementById('dlSummaryPdf').href = `/export.pdf?days=${d}&dataset=summary`;
    document.getElementById('dlSummaryCsv').href = `/export.csv?days=${d}&dataset=summary`;
    document.getElementById('dlLoginsPdf').href = `/export.pdf?days=${d}&dataset=logins`;
    document.getElementById('dlEventsCsv').href = `/export.csv?days=${d}&dataset=events`;
    document.getElementById('dlThreatsPdf').href = `/export.pdf?days=${d}&dataset=threats`;
    document.getElementById('dlAlertsCsv').href = `/export.csv?days=${d}&dataset=alerts`;
    document.getElementById('dlIncidentsPdf').href = `/export.pdf?days=${d}&dataset=incidents`;
    document.getElementById('dlIncidentsCsv').href = `/export.csv?days=${d}&dataset=incidents`;

    const kpis = document.getElementById('repKpis');
    if (kpis) {
      const b = data.display_bands || {};
      kpis.innerHTML = `
        <article class="kpi-card accent-cyan"><div class="kpi-top"><span>Total Events</span></div><strong class="kpi-value">${data.events.total}</strong><span class="kpi-sub">Last ${d} day(s)</span></article>
        <article class="kpi-card accent-red"><div class="kpi-top"><span>Failed Logins</span></div><strong class="kpi-value">${data.events.failures}</strong><span class="kpi-sub">Rejected attempts</span></article>
        <article class="kpi-card accent-green"><div class="kpi-top"><span>Successful Logins</span></div><strong class="kpi-value">${data.events.successes}</strong><span class="kpi-sub">Accepted attempts</span></article>
        <article class="kpi-card accent-orange"><div class="kpi-top"><span>Crit / High / Med / Low</span></div><strong class="kpi-value">${b.critical || 0}/${b.high || 0}/${b.medium || 0}/${b.low || 0}</strong><span class="kpi-sub">Alert display bands</span></article>
        <article class="kpi-card accent-blue"><div class="kpi-top"><span>Incidents</span></div><strong class="kpi-value">${data.incidents.total}</strong><span class="kpi-sub">${data.incidents.open} currently open</span></article>`;
    }

    const daily = data.daily_breakdown || [];
    drawGroupedBars('chartRepDaily', {
      labels: daily.length ? daily.map((r) => String(r.day).slice(5)) : ['No Data'],
      groups: [
        { label: 'Failed', color: '#ef4444', values: daily.length ? daily.map((r) => r.failures) : [0] },
        { label: 'Success', color: '#10b981', values: daily.length ? daily.map((r) => r.successes) : [0] }
      ]
    });

    const topBody = document.getElementById('repTopSources');
    if (topBody) {
      topBody.innerHTML = data.top_sources?.length
        ? data.top_sources.map((s) => `<tr><td class="mono text-strong">${esc(s.source_ip)}</td><td class="mono text-red">${s.failures}</td><td class="mono">${s.accounts}</td><td class="muted">${esc(s.address_context)}</td></tr>`).join('')
        : '<tr><td colspan="4" class="empty-cell">No failed login sources in this period.</td></tr>';
    }

    const alBody = document.getElementById('repAlertRows');
    if (alBody) {
      alBody.innerHTML = data.recent_alerts?.length
        ? data.recent_alerts.map((a) => `<tr><td class="mono">#${Number(a.alert_id)}</td><td>${sevBadge(a.display_band)}</td><td class="mono">${esc(a.username)}</td><td class="mono">${esc(a.source_ip)}</td><td class="mono">${a.failure_count}</td><td>${statusBadge(a.status)}</td></tr>`).join('')
        : '<tr><td colspan="6" class="empty-cell">No alerts in this window.</td></tr>';
    }

    const incBody = document.getElementById('repIncRows');
    if (incBody) {
      incBody.innerHTML = data.recent_incidents?.length
        ? data.recent_incidents.map((i) => `<tr><td class="mono">#${Number(i.incident_id)}</td><td>${sevBadge(i.severity)}</td><td>${esc(i.title)}</td><td>${statusBadge(i.status)}</td><td class="mono">${dateText(i.updated_at)}</td></tr>`).join('')
        : '<tr><td colspan="5" class="empty-cell">No incidents in this window.</td></tr>';
    }
  } catch (err) {
    toast(err.message, true);
  }
}
