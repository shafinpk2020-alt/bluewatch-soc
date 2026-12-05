import { loadDashboard } from './views/dashboard.js';
import { loadEvents } from './views/events.js';
import { loadThreats } from './views/threats.js';
import { loadIncidents } from './views/incidents.js';
import { loadNetwork } from './views/network.js';
import { loadIntel } from './views/intel.js';
import { loadAlerts } from './views/alerts.js';
import { loadReports } from './views/reports.js';
import { loadSystem } from './views/system.js';
import { loadUsers } from './views/users.js';
import { loadSettings } from './views/settings.js';

const titles = {
  dashboard: 'Overview Dashboard',
  events: 'Security Events',
  threats: 'Threat Detection',
  incidents: 'Incident Management',
  network: 'Network Monitoring',
  intel: 'IP Intelligence',
  alerts: 'Alerts & Notifications',
  reports: 'Reports & Analytics',
  system: 'System Health',
  users: 'User & Access Management',
  settings: 'Settings'
};

const loaders = {
  dashboard: loadDashboard,
  events: loadEvents,
  threats: loadThreats,
  incidents: loadIncidents,
  network: loadNetwork,
  intel: loadIntel,
  alerts: loadAlerts,
  reports: loadReports,
  system: loadSystem,
  users: loadUsers,
  settings: loadSettings
};

const commonViews = ['dashboard', 'events', 'threats', 'incidents', 'network', 'intel', 'alerts', 'reports', 'system', 'settings'];
const allowedByRole = {
  admin: new Set(Object.keys(titles)),
  analyst: new Set(commonViews),
  viewer: new Set(commonViews)
};

let currentView = 'dashboard';

export function getCurrentView() {
  return currentView;
}

export function reloadCurrentView() {
  return loaders[currentView]?.();
}

export function startRouter(role = 'viewer') {
  const allowed = allowedByRole[role] || allowedByRole.viewer;
  const usersNav = document.getElementById('navUsers');
  if (usersNav) usersNav.hidden = role !== 'admin';

  function route() {
    const requested = (location.hash.match(/^#\/([a-z-]+)/i) || [])[1] || 'dashboard';
    const name = allowed.has(requested) ? requested : 'dashboard';
    if (requested !== name) history.replaceState(null, '', '#/dashboard');
    currentView = name;

    document.querySelectorAll('.view-section').forEach((section) => {
      section.hidden = section.id !== `view-${name}`;
    });
    document.querySelectorAll('.nav-item[data-view]').forEach((item) => {
      item.classList.toggle('active', item.dataset.view === name);
    });
    const titleEl = document.getElementById('pageTitle');
    if (titleEl) titleEl.textContent = titles[name] || 'Overview Dashboard';

    document.getElementById('sidebar')?.classList.remove('open');
    document.getElementById('menuToggle')?.setAttribute('aria-expanded', 'false');

    loaders[name]?.();
  }

  document.querySelectorAll('[data-view]').forEach((item) => {
    item.addEventListener('click', () => {
      location.hash = `#/${item.dataset.view}`;
    });
  });

  window.addEventListener('hashchange', route);
  if (!location.hash) location.replace('#/dashboard');
  else route();
}
