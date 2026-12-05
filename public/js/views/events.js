import { requestJson, postJson } from '../api.js';
import { canMutate, consumePendingTarget } from '../store.js';
import { esc, dateText, sevBadge, outcomeBadge, statusBadge, originBadge, toast, openDrawer, openModal } from '../ui.js';
import { refreshTopbarStatus } from '../app.js';

const state = { page: 1, sort: 'time', dir: 'desc' };

export async function loadEvents() {
  const root = document.getElementById('view-events');
  if (!root) return;

  if (!root.dataset.rendered) {
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">TELEMETRY EXPLORER · LOGIN &amp; AUTHENTICATION LOGS</p>
          <h1>Security Events</h1>
          <p class="muted">Real-time search, classification, and forensic inspection of authentication records stored in SQLite.</p>
        </div>
        <div class="heading-actions">
          ${canMutate() ? '<button class="button button-primary" id="evSimulateBtn" type="button">＋ Simulate Auth Event</button>' : ''}
        </div>
      </div>

      <article class="panel table-panel">
        <div class="filters-row">
          <div class="search-box">
            <span aria-hidden="true">⌕</span>
            <input id="evSearch" type="search" maxlength="100" placeholder="Search username or source IP…">
          </div>
          <select id="evOutcome" aria-label="Filter by outcome">
            <option value="">All outcomes</option>
            <option value="failure">Failure</option>
            <option value="success">Success</option>
          </select>
          <select id="evSeverity" aria-label="Filter by severity">
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <select id="evSource" aria-label="Filter by source">
            <option value="">All sources</option>
            <option value="demo_simulator">Demo Simulator</option>
            <option value="sample_data">Sample Data</option>
          </select>
          <button id="evApplyBtn" class="button button-secondary" type="button">Apply</button>
        </div>

        <div class="table-scroll">
          <table>
            <thead>
              <tr>
                <th><button class="sort-btn" data-sort="time" type="button">Timestamp (UTC) ↕</button></th>
                <th>Severity</th>
                <th><button class="sort-btn" data-sort="username" type="button">Username ↕</button></th>
                <th><button class="sort-btn" data-sort="ip" type="button">Source IP ↕</button></th>
                <th><button class="sort-btn" data-sort="outcome" type="button">Outcome ↕</button></th>
                <th>Event Source</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody id="evRows"><tr><td colspan="7" class="empty-cell">Loading security events…</td></tr></tbody>
          </table>
        </div>

        <div class="table-footer">
          <span id="evCount" class="muted">0 events</span>
          <div class="pagination">
            <button id="evPrev" class="button button-small button-secondary" type="button">Previous</button>
            <span id="evPageLabel">Page 1 of 1</span>
            <button id="evNext" class="button button-small button-secondary" type="button">Next</button>
          </div>
        </div>
      </article>`;

    document.getElementById('evApplyBtn')?.addEventListener('click', () => { state.page = 1; fetchEvents(); });
    document.getElementById('evSearch')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { state.page = 1; fetchEvents(); } });
    ['evOutcome', 'evSeverity', 'evSource'].forEach((id) => {
      document.getElementById(id)?.addEventListener('change', () => { state.page = 1; fetchEvents(); });
    });

    root.querySelectorAll('.sort-btn[data-sort]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextSort = btn.dataset.sort;
        if (state.sort === nextSort) state.dir = state.dir === 'desc' ? 'asc' : 'desc';
        else { state.sort = nextSort; state.dir = 'desc'; }
        state.page = 1;
        fetchEvents();
      });
    });

    document.getElementById('evPrev')?.addEventListener('click', () => { state.page = Math.max(1, state.page - 1); fetchEvents(); });
    document.getElementById('evNext')?.addEventListener('click', () => { state.page += 1; fetchEvents(); });

    document.getElementById('evRows')?.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-inspect-event]');
      if (btn) inspectEvent(Number(btn.dataset.inspectEvent));
    });

    document.getElementById('evSimulateBtn')?.addEventListener('click', () => openSimulateModal());
    root.dataset.rendered = '1';
  }

  const pendingQuery = consumePendingTarget('eventQuery');
  if (pendingQuery) {
    const input = document.getElementById('evSearch');
    if (input) input.value = pendingQuery;
    state.page = 1;
  }

  await fetchEvents();

  const pendingId = consumePendingTarget('eventId');
  if (pendingId) inspectEvent(pendingId);
}

async function fetchEvents() {
  const tbody = document.getElementById('evRows');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Loading events…</td></tr>';

  const params = new URLSearchParams({
    page: String(state.page),
    sort: state.sort,
    dir: state.dir,
    q: document.getElementById('evSearch')?.value.trim() || '',
    outcome: document.getElementById('evOutcome')?.value || '',
    severity: document.getElementById('evSeverity')?.value || '',
    source: document.getElementById('evSource')?.value || ''
  });

  try {
    const data = await requestJson(`/api/events?${params}`);
    if (!data.events.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No matching security events found.</td></tr>';
    } else {
      tbody.innerHTML = data.events.map((ev) => `
        <tr>
          <td class="mono">${dateText(ev.event_time, true)}</td>
          <td>${sevBadge(ev.severity)}</td>
          <td class="mono text-strong">${esc(ev.username)}</td>
          <td class="mono">${esc(ev.source_ip)}</td>
          <td>${outcomeBadge(ev.outcome)}</td>
          <td>${originBadge(ev.source)}</td>
          <td><button class="button button-small button-secondary" data-inspect-event="${Number(ev.event_id)}" type="button">Investigate</button></td>
        </tr>`).join('');
    }
    state.page = data.page;
    document.getElementById('evCount').textContent = `${data.total} event${data.total === 1 ? '' : 's'} matched`;
    document.getElementById('evPageLabel').textContent = `Page ${data.page} of ${data.pages}`;
    document.getElementById('evPrev').disabled = data.page <= 1;
    document.getElementById('evNext').disabled = data.page >= data.pages;
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${esc(err.message)}</td></tr>`;
  }
}

async function inspectEvent(eventId) {
  const body = openDrawer({
    eyebrow: 'EVENT FORENSIC RECORD',
    title: `Security Event #${eventId}`,
    subtitle: 'Correlated alerts and nearby source IP telemetry',
    bodyHtml: '<div class="empty-cell">Loading event details…</div>'
  });
  if (!body) return;

  try {
    const data = await requestJson(`/api/events/${eventId}`);
    const ev = data.event;
    body.innerHTML = `
      <div class="kv-grid">
        <div class="kv-box"><span>Timestamp (UTC)</span><strong class="mono">${dateText(ev.event_time, true)}</strong></div>
        <div class="kv-box"><span>Classification</span><strong>${sevBadge(ev.severity)} ${outcomeBadge(ev.outcome)}</strong></div>
        <div class="kv-box"><span>Username</span><strong class="mono">${esc(ev.username)}</strong></div>
        <div class="kv-box"><span>Source IP</span><strong class="mono">${esc(ev.source_ip)}</strong></div>
        <div class="kv-box"><span>Event Origin</span><strong>${originBadge(ev.source)}</strong></div>
        <div class="kv-box"><span>Destination Scope</span><strong class="muted">${ev.destination_recorded ? 'Recorded' : 'Local Auth (No Dest IP)'}</strong></div>
      </div>

      <div class="notice notice-info mb-16">${esc(data.destination_note)}</div>

      ${canMutate() ? `
        <div class="action-group mb-16">
          <button class="button button-primary" id="evCreateIncidentBtn" type="button">⚑ Open Incident from Event</button>
          <button class="button button-danger" id="evBlockIpBtn" type="button">◎ Block Source IP</button>
        </div>` : ''}

      <h3>Correlated Alerts (${data.related_alerts.length})</h3>
      ${data.related_alerts.length ? `
        <div class="timeline-list mb-16">
          ${data.related_alerts.map((a) => `
            <div class="timeline-item">
              <div class="timeline-meta"><span>Alert #${Number(a.alert_id)}</span><span>${dateText(a.last_seen_utc)}</span></div>
              <div>${sevBadge(a.display_band)} ${statusBadge(a.status)} · <span class="mono">${Number(a.failure_count)}</span> failures</div>
            </div>`).join('')}
        </div>` : '<p class="muted mb-16">No stored alerts match this username and source IP.</p>'}

      <h3>Nearby Activity from ${esc(ev.source_ip)}</h3>
      ${data.nearby.length ? `
        <div class="table-scroll">
          <table>
            <thead><tr><th>Time (UTC)</th><th>User</th><th>Outcome</th><th>Origin</th></tr></thead>
            <tbody>
              ${data.nearby.map((n) => `<tr><td class="mono">${dateText(n.event_time, true)}</td><td class="mono">${esc(n.username)}</td><td>${outcomeBadge(n.outcome)}</td><td>${originBadge(n.source)}</td></tr>`).join('')}
            </tbody>
          </table>
        </div>` : '<p class="muted">No other events recorded for this IP.</p>'}`;

    document.getElementById('evCreateIncidentBtn')?.addEventListener('click', () => {
      openModal({
        eyebrow: 'NEW INCIDENT',
        title: `Open Incident for Event #${ev.event_id}`,
        bodyHtml: `
          <div class="stack-form">
            <div><label for="incEvTitle">Title</label><input id="incEvTitle" value="Suspicious ${esc(ev.outcome)} activity for ${esc(ev.username)}" maxlength="140"></div>
            <div><label for="incEvSev">Severity</label><select id="incEvSev"><option value="critical">Critical</option><option value="high" selected>High</option><option value="medium">Medium</option><option value="low">Low</option></select></div>
            <div><label for="incEvDesc">Description</label><textarea id="incEvDesc" rows="3" placeholder="Investigation context…"></textarea></div>
          </div>`,
        confirmLabel: 'Create Incident',
        onConfirm: async (close) => {
          const res = await postJson('/api/incidents', {
            event_id: ev.event_id,
            source_ip: ev.source_ip,
            title: document.getElementById('incEvTitle').value.trim(),
            severity: document.getElementById('incEvSev').value,
            description: document.getElementById('incEvDesc').value.trim()
          });
          close();
          toast(res.message || 'Incident created.');
          refreshTopbarStatus();
        }
      });
    });

    document.getElementById('evBlockIpBtn')?.addEventListener('click', () => {
      openModal({
        eyebrow: 'LOCAL IP BLOCK',
        title: `Block ${ev.source_ip}`,
        subtitle: 'Marks this IP as blocked in the local BlueWatch console (does not alter host firewall).',
        bodyHtml: `<div class="stack-form"><div><label for="evBlockReason">Block reason</label><input id="evBlockReason" maxlength="250" value="Investigated suspicious auth activity from ${esc(ev.source_ip)}"></div></div>`,
        confirmLabel: 'Block IP',
        confirmClass: 'button-danger',
        onConfirm: async (close) => {
          const res = await postJson('/api/intel/block', {
            source_ip: ev.source_ip,
            reason: document.getElementById('evBlockReason').value.trim()
          });
          close();
          toast(res.message);
        }
      });
    });
  } catch (err) {
    body.innerHTML = `<div class="notice notice-error">${esc(err.message)}</div>`;
  }
}

function openSimulateModal() {
  openModal({
    eyebrow: 'DEMO TELEMETRY GENERATOR',
    title: 'Simulate Authentication Event',
    subtitle: 'Safe demo tool: records username, IP, and outcome only. No passwords are collected.',
    bodyHtml: `
      <div class="stack-form">
        <div><label for="mSimUser">Demo username</label><input id="mSimUser" maxlength="64" placeholder="e.g. alice or svc-auth" required></div>
        <div class="two-fields">
          <div><label for="mSimIp">Source IP</label><input id="mSimIp" maxlength="45" value="192.0.2.25" required></div>
          <div><label for="mSimOutcome">Outcome</label><select id="mSimOutcome"><option value="failure">Failure</option><option value="success">Success</option></select></div>
        </div>
      </div>`,
    confirmLabel: 'Record Event',
    onConfirm: async (close) => {
      const res = await postJson('/api/events', {
        username: document.getElementById('mSimUser').value.trim(),
        source_ip: document.getElementById('mSimIp').value.trim(),
        outcome: document.getElementById('mSimOutcome').value
      });
      close();
      toast(res.message);
      await Promise.all([fetchEvents(), refreshTopbarStatus()]);
    }
  });
}
