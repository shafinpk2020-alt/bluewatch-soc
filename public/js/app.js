import { requestJson, postJson } from './api.js';
import { setCsrf, setUser, setPendingTarget, canMutate } from './store.js';
import { esc, toast, dateText, sevBadge, statusBadge, closeModal, closeDrawer } from './ui.js';
import { startRouter, reloadCurrentView } from './router.js';

let searchTimer = null;

function updateClock() {
  const now = new Date();
  const utcEl = document.getElementById('clockUtc');
  const localEl = document.getElementById('clockLocal');
  if (utcEl) {
    utcEl.textContent = `${now.toISOString().slice(11, 19)} UTC`;
  }
  if (localEl) {
    localEl.textContent = new Intl.DateTimeFormat(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    }).format(now);
  }
}

export async function refreshTopbarStatus() {
  try {
    const [health, notifs] = await Promise.all([
      requestJson('/api/health').catch(() => ({ status: 'degraded' })),
      requestJson('/api/notifications').catch(() => null)
    ]);

    const pill = document.getElementById('topbarSystemPill');
    const dot = document.getElementById('topbarSystemDot');
    const sideDot = document.getElementById('sidebarStatusDot');
    const text = document.getElementById('topbarSystemText');
    const ok = health?.status === 'ok';
    pill?.classList.toggle('degraded', !ok);
    dot?.classList.toggle('degraded', !ok);
    sideDot?.classList.toggle('degraded', !ok);
    if (text) text.textContent = ok ? 'OPERATIONAL' : 'DEGRADED';

    if (notifs) {
      const openAlerts = Number(notifs.counts?.open_alerts || 0);
      const openIncidents = Number(notifs.counts?.open_incidents || 0);
      const totalBadge = openAlerts + Number(notifs.counts?.escalated_incidents || 0);

      const notifCount = document.getElementById('notifCount');
      if (notifCount) {
        notifCount.textContent = totalBadge > 99 ? '99+' : String(totalBadge);
        notifCount.hidden = totalBadge === 0;
      }

      const navAlerts = document.getElementById('navAlertsBadge');
      if (navAlerts) {
        navAlerts.textContent = String(openAlerts);
        navAlerts.hidden = openAlerts === 0;
      }

      const navInc = document.getElementById('navIncidentsBadge');
      if (navInc) {
        navInc.textContent = String(openIncidents);
        navInc.hidden = openIncidents === 0;
      }

      renderNotifications(notifs);
    }
  } catch {
    // Non-fatal background refresh error
  }
}

function renderNotifications(data) {
  const list = document.getElementById('notifList');
  if (!list) return;
  const alerts = data.alerts || [];
  const incidents = data.incidents || [];

  if (!alerts.length && !incidents.length) {
    list.innerHTML = '<div class="empty-cell">No active alerts or open incidents.</div>';
    return;
  }

  const alertHtml = alerts.map((a) => `
    <div class="notif-item">
      <div class="notif-item-top">
        <span>${sevBadge(a.display_band)} <strong class="mono">${esc(a.username)}</strong></span>
        ${statusBadge(a.status)}
      </div>
      <div class="muted">Source IP: <span class="mono">${esc(a.source_ip)}</span> · ${esc(a.failure_count)} failures</div>
      <div class="notif-item-actions">
        <button class="button button-small button-secondary" data-notif-alert="${Number(a.alert_id)}" type="button">Investigate</button>
        ${a.status === 'new' && canMutate() ? `<button class="button button-small button-primary" data-notif-ack="${Number(a.alert_id)}" type="button">Acknowledge</button>` : ''}
      </div>
    </div>`).join('');

  const incHtml = incidents.map((i) => `
    <div class="notif-item">
      <div class="notif-item-top">
        <span>${sevBadge(i.severity)} <strong>#${Number(i.incident_id)}</strong></span>
        ${statusBadge(i.status)}
      </div>
      <div>${esc(i.title)}</div>
      <div class="notif-item-actions">
        <button class="button button-small button-secondary" data-notif-inc="${Number(i.incident_id)}" type="button">Open Incident</button>
      </div>
    </div>`).join('');

  list.innerHTML = alertHtml + incHtml;
}

function renderSearchPopover(data) {
  const pop = document.getElementById('searchPopover');
  if (!pop) return;
  const hasAny = (data.events?.length || 0) + (data.alerts?.length || 0) + (data.incidents?.length || 0) + (data.ips?.length || 0) > 0;
  if (!hasAny) {
    pop.innerHTML = `<div class="empty-cell">No matches for "${esc(data.query)}" in local database.</div>`;
    pop.hidden = false;
    return;
  }
  const sections = [];
  if (data.ips?.length) {
    sections.push(`<div class="search-group-title">IP Addresses</div>` + data.ips.map((ip) => `
      <button class="search-result-item" data-search-ip="${esc(ip.source_ip)}" type="button">
        <span class="mono text-strong">${esc(ip.source_ip)}</span>
        <span class="muted">${ip.failures} failures · ${ip.is_blocked ? 'Blocked' : 'Not blocked'}</span>
      </button>`).join(''));
  }
  if (data.alerts?.length) {
    sections.push(`<div class="search-group-title">Alerts</div>` + data.alerts.map((a) => `
      <button class="search-result-item" data-search-alert="${Number(a.alert_id)}" type="button">
        <span>${sevBadge(a.display_band)} <strong class="mono">${esc(a.username)}</strong> (${esc(a.source_ip)})</span>
        ${statusBadge(a.status)}
      </button>`).join(''));
  }
  if (data.incidents?.length) {
    sections.push(`<div class="search-group-title">Incidents</div>` + data.incidents.map((i) => `
      <button class="search-result-item" data-search-inc="${Number(i.incident_id)}" type="button">
        <span>#${Number(i.incident_id)} ${esc(i.title)}</span>
        ${statusBadge(i.status)}
      </button>`).join(''));
  }
  if (data.events?.length) {
    sections.push(`<div class="search-group-title">Security Events</div>` + data.events.map((e) => `
      <button class="search-result-item" data-search-event="${Number(e.event_id)}" type="button">
        <span><strong class="mono">${esc(e.username)}</strong> @ <span class="mono">${esc(e.source_ip)}</span></span>
        <span class="muted">${dateText(e.event_time)}</span>
      </button>`).join(''));
  }
  pop.innerHTML = sections.join('');
  pop.hidden = false;
}

function setupShellInteractions() {
  document.getElementById('menuToggle')?.addEventListener('click', (event) => {
    const sidebar = document.getElementById('sidebar');
    sidebar?.classList.toggle('open');
    event.currentTarget.setAttribute('aria-expanded', sidebar?.classList.contains('open') ? 'true' : 'false');
  });

  document.getElementById('signOut')?.addEventListener('click', async () => {
    try {
      await postJson('/api/auth/logout', {});
      window.location.assign('/login.html');
    } catch (error) {
      toast(error.message, true);
    }
  });

  const searchInput = document.getElementById('globalSearchInput');
  const searchPop = document.getElementById('searchPopover');
  searchInput?.addEventListener('input', () => {
    clearTimeout(searchTimer);
    const q = searchInput.value.trim();
    if (q.length < 2) {
      if (searchPop) searchPop.hidden = true;
      return;
    }
    searchTimer = setTimeout(async () => {
      try {
        const res = await requestJson(`/api/search?q=${encodeURIComponent(q)}`);
        renderSearchPopover(res);
      } catch {
        if (searchPop) searchPop.hidden = true;
      }
    }, 220);
  });

  searchPop?.addEventListener('click', (e) => {
    const ipBtn = e.target.closest('[data-search-ip]');
    const alertBtn = e.target.closest('[data-search-alert]');
    const incBtn = e.target.closest('[data-search-inc]');
    const evBtn = e.target.closest('[data-search-event]');
    searchPop.hidden = true;
    if (ipBtn) {
      setPendingTarget('ip', ipBtn.dataset.searchIp);
      location.hash = '#/intel';
    } else if (alertBtn) {
      setPendingTarget('alertId', Number(alertBtn.dataset.searchAlert));
      location.hash = '#/alerts';
    } else if (incBtn) {
      setPendingTarget('incidentId', Number(incBtn.dataset.searchInc));
      location.hash = '#/incidents';
    } else if (evBtn) {
      setPendingTarget('eventId', Number(evBtn.dataset.searchEvent));
      location.hash = '#/events';
    }
  });

  const notifToggle = document.getElementById('notifToggle');
  const notifPop = document.getElementById('notifPopover');
  notifToggle?.addEventListener('click', (e) => {
    e.stopPropagation();
    const opening = notifPop.hidden;
    notifPop.hidden = !opening;
    notifToggle.setAttribute('aria-expanded', opening ? 'true' : 'false');
    if (opening) refreshTopbarStatus();
  });

  document.getElementById('notifViewAll')?.addEventListener('click', () => {
    notifPop.hidden = true;
    location.hash = '#/alerts';
  });

  document.getElementById('notifList')?.addEventListener('click', async (e) => {
    const ack = e.target.closest('[data-notif-ack]');
    const inv = e.target.closest('[data-notif-alert]');
    const inc = e.target.closest('[data-notif-inc]');
    if (ack) {
      ack.disabled = true;
      try {
        await postJson(`/api/alerts/${Number(ack.dataset.notifAck)}/status`, { status: 'reviewing' });
        toast('Alert acknowledged.');
        await refreshTopbarStatus();
        reloadCurrentView();
      } catch (err) {
        toast(err.message, true);
      }
    } else if (inv) {
      notifPop.hidden = true;
      setPendingTarget('alertId', Number(inv.dataset.notifAlert));
      if (location.hash === '#/alerts') reloadCurrentView();
      else location.hash = '#/alerts';
    } else if (inc) {
      notifPop.hidden = true;
      setPendingTarget('incidentId', Number(inc.dataset.notifInc));
      if (location.hash === '#/incidents') reloadCurrentView();
      else location.hash = '#/incidents';
    }
  });

  document.addEventListener('click', (e) => {
    if (!e.target.closest('#globalSearchWrap') && searchPop) searchPop.hidden = true;
    if (!e.target.closest('#notifWrap') && notifPop) {
      notifPop.hidden = true;
      notifToggle?.setAttribute('aria-expanded', 'false');
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
      e.preventDefault();
      searchInput?.focus();
    } else if (e.key === 'Escape') {
      closeModal();
      closeDrawer();
      if (searchPop) searchPop.hidden = true;
      if (notifPop) notifPop.hidden = true;
    }
  });
}

async function start() {
  try {
    const me = await requestJson('/api/auth/me');
    setCsrf(me.csrfToken);
    setUser(me);
    document.querySelector('meta[name="csrf-token"]')?.setAttribute('content', me.csrfToken);

    const displayName = me.display_name || me.username;
    document.getElementById('adminName').textContent = displayName;
    document.getElementById('adminRole').textContent = String(me.role || 'viewer').toUpperCase();
    document.getElementById('userInitial').textContent = Array.from(displayName)[0]?.toUpperCase() || 'A';
    document.getElementById('appShell').hidden = false;

    updateClock();
    setInterval(updateClock, 1000);
    setupShellInteractions();
    startRouter(me.role);
    refreshTopbarStatus();
    setInterval(refreshTopbarStatus, 30000);
  } catch {
    window.location.replace('/login.html');
  }
}

window.addEventListener('resize', () => {
  if (['#/dashboard', '#/network', '#/reports'].includes(location.hash)) {
    reloadCurrentView();
  }
});

start();
