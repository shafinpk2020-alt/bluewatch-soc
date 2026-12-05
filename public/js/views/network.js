import { requestJson } from '../api.js';
import { setPendingTarget } from '../store.js';
import { esc, dateText, shortHour, outcomeBadge, originBadge, toast } from '../ui.js';
import { drawAreaLineChart, drawDonutChart } from '../charts.js';

const state = { hours: 24 };

export async function loadNetwork() {
  const root = document.getElementById('view-network');
  if (!root) return;

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">TRAFFIC &amp; CONNECTION TELEMETRY</p>
          <h1>Network Monitoring</h1>
          <p class="muted">Authentication flow monitoring from source endpoints to the BlueWatch service.</p>
        </div>
        <div class="heading-actions">
          <select id="netHours" class="select" aria-label="Time window">
            <option value="1">Last 1 Hour</option>
            <option value="24" selected>Last 24 Hours</option>
            <option value="168">Last 7 Days</option>
          </select>
        </div>
      </div>

      <div id="netNotice" class="notice notice-info mb-16">Loading network telemetry…</div>

      <div class="kpi-grid-4" id="netKpis"></div>

      <div class="charts-grid-2">
        <article class="panel">
          <div class="panel-heading">
            <div><h2>Authentication Traffic Volume</h2><p class="muted">Events per hour (UTC) · unit: authentication_events</p></div>
            <div class="chart-legend"><span class="legend-item"><i class="legend-dot" data-c="#22d3ee"></i>Total</span><span class="legend-item"><i class="legend-dot" data-c="#ef4444"></i>Failures</span></div>
          </div>
          <div class="chart-wrap tall"><canvas id="chartNetTraffic"></canvas></div>
        </article>

        <article class="panel">
          <div class="panel-heading">
            <div><h2>Traffic Origin &amp; Outcome Split</h2><p class="muted">Breakdown across sample vs simulator event origins</p></div>
          </div>
          <div class="chart-wrap tall"><canvas id="chartNetMix"></canvas></div>
        </article>
      </div>

      <article class="panel table-panel">
        <div class="panel-heading">
          <div><h2>Recent Source → Destination Flows</h2><p class="muted">Latest authentication requests recorded by BlueWatch</p></div>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>Timestamp (UTC)</th><th>Source IP</th><th>Destination</th><th>Target Account</th><th>Outcome</th><th>Origin</th><th>Context</th></tr>
            </thead>
            <tbody id="netFlows"><tr><td colspan="7" class="empty-cell">Loading flows…</td></tr></tbody>
          </table>
        </div>
      </article>`;

    root.querySelectorAll('.legend-dot[data-c]').forEach((el) => { el.style.background = el.dataset.c; });

    document.getElementById('netHours')?.addEventListener('change', (e) => {
      state.hours = Number(e.target.value);
      fetchNetwork();
    });

    document.getElementById('netFlows')?.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-net-ip]');
      if (btn) {
        setPendingTarget('ip', btn.dataset.netIp);
        location.hash = '#/intel';
      }
    });

    root.dataset.rendered = '1';
  }

  await fetchNetwork();
}

async function fetchNetwork() {
  const kpis = document.getElementById('netKpis');
  const flowsEl = document.getElementById('netFlows');
  const noticeEl = document.getElementById('netNotice');
  try {
    const data = await requestJson(`/api/network?hours=${state.hours}`);
    const s = data.summary || {};

    if (noticeEl) {
      noticeEl.innerHTML = `<strong>Telemetry Scope:</strong> ${esc(data.destination?.note)} Destination node displayed: <span class="mono">${esc(data.destination?.displayed_address)}</span> (${esc(data.destination?.service)}).`;
    }

    if (kpis) {
      kpis.innerHTML = `
        <article class="kpi-card accent-cyan"><div class="kpi-top"><span>Total Auth Flows</span></div><strong class="kpi-value">${s.total ?? 0}</strong><span class="kpi-sub">Window: ${data.hours}h</span></article>
        <article class="kpi-card accent-red"><div class="kpi-top"><span>Failed Flows</span></div><strong class="kpi-value">${s.failures ?? 0}</strong><span class="kpi-sub">Rejected attempts</span></article>
        <article class="kpi-card accent-green"><div class="kpi-top"><span>Successful Flows</span></div><strong class="kpi-value">${s.successes ?? 0}</strong><span class="kpi-sub">Accepted attempts</span></article>
        <article class="kpi-card accent-blue"><div class="kpi-top"><span>Unique Source IPs</span></div><strong class="kpi-value">${s.sources ?? 0}</strong><span class="kpi-sub">Distinct origins</span></article>`;
    }

    const hourly = data.hourly || [];
    drawAreaLineChart('chartNetTraffic', {
      labels: hourly.map((h) => (data.hours > 24 ? `${String(h.hour).slice(5, 10)} ${shortHour(h.hour)}` : shortHour(h.hour))),
      series: [
        { label: 'Total', color: '#22d3ee', fill: 'rgba(34, 211, 238, 0.2)', values: hourly.map((h) => h.total) },
        { label: 'Failures', color: '#ef4444', fill: 'rgba(239, 68, 68, 0.16)', values: hourly.map((h) => h.failures) }
      ]
    });

    const sampleCount = (data.by_source || []).find((x) => x.source === 'sample_data')?.total || 0;
    const simCount = (data.by_source || []).find((x) => x.source === 'demo_simulator')?.total || 0;
    drawDonutChart('chartNetMix', {
      centerLabel: 'FLOWS',
      segments: [
        { label: 'Demo Simulator', value: simCount, color: '#3b82f6' },
        { label: 'Sample Data', value: sampleCount, color: '#06b6d4' }
      ]
    });

    if (flowsEl) {
      const flows = data.flows || [];
      if (!flows.length) {
        flowsEl.innerHTML = `<tr><td colspan="7" class="empty-cell">No authentication traffic recorded in the last ${data.hours} hour(s). Switch to 7 Days or simulate an event.</td></tr>`;
      } else {
        flowsEl.innerHTML = flows.map((f) => `
          <tr>
            <td class="mono">${dateText(f.event_time, true)}</td>
            <td><button class="button button-quiet mono" data-net-ip="${esc(f.source_ip)}" type="button">${esc(f.source_ip)}</button>${f.is_blocked ? ' <span class="badge sev-critical">Blocked</span>' : ''}</td>
            <td class="mono muted">${esc(data.destination?.displayed_address || '127.0.0.1')} <span class="text-muted">(local auth)</span></td>
            <td class="mono text-strong">${esc(f.username)}</td>
            <td>${outcomeBadge(f.outcome)}</td>
            <td>${originBadge(f.event_source)}</td>
            <td class="muted">${esc(f.address_context)}</td>
          </tr>`).join('');
      }
    }
  } catch (err) {
    toast(err.message, true);
  }
}
