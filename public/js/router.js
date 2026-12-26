import { closeDialogs, mount, loading, empty } from './ui.js';
import { hideTip } from './charts.js';

// Each page is loaded when it is first opened. A page is `export default async (root, ctx) => refresh?`.
export const PAGES = {
  dashboard: ['SOC Command Center', () => import('./views/dashboard.js')], workspace: ['My Workspace', () => import('./views/workspace.js')],
  events: ['Security Events', () => import('./views/events.js')], network: ['Network Activity', () => import('./views/network.js')],
  alerts: ['Alert Management', () => import('./views/alerts.js')], incidents: ['Incident Management', () => import('./views/incidents.js')],
  automation: ['Response Automation', () => import('./views/automation.js')], hunting: ['Threat Hunting', () => import('./views/hunting.js')],
  intel: ['Threat Intelligence', () => import('./views/intel.js')], mitre: ['MITRE ATT&CK', () => import('./views/mitre.js')],
  threats: ['Detection Rules', () => import('./views/threats.js')], endpoints: ['Endpoint Monitoring', () => import('./views/endpoints.js')],
  reports: ['Reports', () => import('./views/reports.js')], admin: ['System Administration', () => import('./views/admin.js')], settings: ['My Account', () => import('./views/settings.js')]
};
const MOVED = { system: '#/admin/health', users: '#/admin/users' }; // bookmarks from the previous version
let refresh = null;

export const refreshPage = () => Promise.resolve(refresh?.()).catch(() => { /* the next update tries again */ });
export function navigate(hash) { if (location.hash === hash) route(); else location.hash = hash; }
/** Changes the address without loading the page again, so filters survive a reload. */
export const setParams = (path, params) => { const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v)); history.replaceState(null, '', `#/${path}${q.size ? `?${q}` : ''}`); };

export async function route() {
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [requested, id] = path.split('/');
  if (MOVED[requested]) { location.replace(MOVED[requested]); return; }
  const name = Object.hasOwn(PAGES, requested) ? requested : 'dashboard';
  const [title, load] = PAGES[name];
  closeDialogs(); hideTip(); refresh = null;
  document.title = `${title} · BlueWatch`;
  document.getElementById('pageTitle').textContent = title;
  document.getElementById('sidebar').classList.remove('open');
  document.querySelectorAll('.nav-item[data-view]').forEach((a) => { const on = a.dataset.view === name; a.classList.toggle('active', on); if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  // A new element per visit: a slow answer for the previous page lands in a detached node, never on this one.
  const root = document.createElement('div');
  root.className = `view view-${name}`;
  mount(root, loading());
  document.getElementById('page').replaceChildren(root);
  scrollTo(0, 0);
  try {
    const page = await load();
    const result = await page.default(root, { id, params: Object.fromEntries(new URLSearchParams(query)) });
    if (root.isConnected) refresh = typeof result === 'function' ? result : null;
  } catch (error) { mount(root, empty('This page could not be loaded', error.message)); }
}
