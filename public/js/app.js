import { get, requestJson, postJson } from './api.js';
import { setCsrf, setUser, getOrigin, setOrigin } from './store.js';
import { $, html, mount, toast, sev, status, when, empty, wire, icon } from './ui.js';
import { route, navigate, refreshPage } from './router.js';
import { startLive, onLive } from './live.js';

const by = (id) => document.getElementById(id);
const badge = (id, n) => { const el = by(id); el.textContent = n > 99 ? '99+' : String(n); el.hidden = !n; };
const row = (href, left, right) => html`<a class="pop-item" href="${href}"><span>${left}</span><span class="muted">${right}</span></a>`;

export async function refreshCounts() {
  try {
    const n = await get('/api/notifications');
    badge('notifCount', n.counts.unread); badge('navAlerts', n.counts.queue_new); badge('navIncidents', n.counts.open_incidents);
    mount(by('notifList'), n.inbox.length ? n.inbox.map((i) => html`<a class="pop-item ${i.read_at ? '' : 'unread'}" href="${i.link || '#/alerts'}"><span>${sev(i.severity)} <strong>${i.title}</strong><small>${i.body}</small></span><span class="muted">${when(i.created_at)}</span></a>`) : empty('No notifications', 'New high-risk alerts and assignments appear here.'));
  } catch { /* the next refresh tries again */ }
}
function renderSearch(d) {
  const group = (name, rows) => rows?.length > 0 && html`<h3>${name}</h3>${rows}`;
  const body = [
    group('Alerts', d.detections?.map((a) => row(`#/alerts/${a.alert_id}`, html`${sev(a.severity)} ${a.title}`, a.alert_uid))),
    group('Incidents', d.incidents?.map((i) => row(`#/incidents/${i.incident_id}`, html`#${i.incident_id} ${i.title}`, status(i.status)))),
    group('Endpoints', d.endpoints?.map((e) => row(`#/endpoints/${e.endpoint_id}`, e.hostname, 'Endpoint'))),
    group('Sign-in sources', d.ips?.map((i) => row(`#/hunting?pivot=ip&value=${encodeURIComponent(i.source_ip)}`, html`<span class="mono">${i.source_ip}</span>`, `${i.failures} failures`)))
  ].filter(Boolean);
  mount(by('searchPop'), [body, html`<a class="pop-item" href="#/events?q=${encodeURIComponent(`"${d.query.replaceAll('"', '')}"`)}&hours=720"><span>${icon('search')} Search all events for “${d.query}”</span></a>`]);
  by('searchPop').hidden = false;
}
function shell() {
  const search = by('searchInput'), pop = by('searchPop'), notif = by('notifPop'), toggle = by('notifToggle');
  let timer;
  search.addEventListener('input', () => {
    clearTimeout(timer);
    const q = search.value.trim();
    if (q.length < 2) { pop.hidden = true; return; }
    timer = setTimeout(async () => { try { const d = await get('/api/search', { q }); if (search.value.trim() === q) renderSearch(d); } catch { pop.hidden = true; } }, 220);
  });
  search.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !pop.hidden) $(pop, 'a')?.click(); });
  const closeNotif = () => { notif.hidden = true; toggle.setAttribute('aria-expanded', 'false'); };
  document.addEventListener('click', (e) => { if (!e.target.closest('#searchWrap') || e.target.closest('.pop-item')) pop.hidden = true; if (!e.target.closest('#notifWrap') || e.target.closest('.pop-item')) closeNotif(); });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { pop.hidden = true; closeNotif(); }
    if (e.key === '/' && !e.target.closest('input,textarea,select,dialog')) { e.preventDefault(); search.focus(); }
  });
  const theme = () => { const light = document.documentElement.dataset.theme === 'light'; mount(by('themeToggle'), icon(light ? 'moon' : 'sun')); by('themeToggle').setAttribute('aria-label', light ? 'Use dark theme' : 'Use light theme'); };
  theme();
  by('origin').value = getOrigin();
  wire(document.body, {
    menu: () => { const open = by('sidebar').classList.toggle('open'); by('menuToggle').setAttribute('aria-expanded', String(open)); },
    theme: () => { const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light'; document.documentElement.dataset.theme = next; try { localStorage.setItem('bw-theme', next); } catch { /* not saved */ } theme(); },
    signout: async () => { await postJson('/api/auth/logout'); location.assign('/login.html'); },
    origin: (el) => { setOrigin(el.value); route(); },
    notifications: async () => { notif.hidden = !notif.hidden; toggle.setAttribute('aria-expanded', String(!notif.hidden)); if (!notif.hidden) await refreshCounts(); },
    markRead: async () => { await postJson('/api/notifications/read'); await refreshCounts(); }
  });
}
function live() {
  startLive((state) => { by('live').dataset.state = state; by('liveText').textContent = { live: 'Live', connecting: 'Connecting', offline: 'Reconnecting' }[state]; });
  let timer = null;
  onLive((type, data) => {
    if (type === 'notification') toast(data.title, data.severity === 'critical');
    // A burst of events becomes one refresh every two seconds. Open dialogs and half-typed forms are left alone.
    timer ||= setTimeout(() => { timer = null; refreshCounts(); if (!document.querySelector('dialog[open]')) refreshPage(); }, 2000);
  });
}
async function start() {
  let me;
  try { me = await requestJson('/api/auth/me'); } catch { location.replace('/login.html'); return; }
  setCsrf(me.csrfToken); setUser(me);
  by('userName').textContent = me.display_name || me.username; by('userRole').textContent = me.role_label;
  by('userInitial').textContent = Array.from(me.display_name || me.username)[0].toUpperCase();
  by('appShell').hidden = false;
  const clock = () => { by('clock').textContent = `${new Date().toISOString().slice(11, 19)} UTC`; };
  clock(); setInterval(clock, 1000);
  document.querySelectorAll('[data-icon]').forEach((el) => mount(el, icon(el.dataset.icon)));
  shell(); live(); refreshCounts(); setInterval(refreshCounts, 60000);
  addEventListener('hashchange', route);
  if (location.hash) route(); else navigate('#/dashboard');
}
start();
