import { can } from '../store.js';
import { html, mount, head, tabs, empty } from '../ui.js';
import { sources, health, audit } from './system.js';
import { users } from './users.js';
import { platform } from './settings.js';

// [id, label, allowed, view]
const TABS = [['sources', 'Log sources', () => can('log.ingest'), sources], ['users', 'Users and roles', () => can('user.manage'), users], ['settings', 'Settings', () => can('settings.manage') || can('demo.manage'), platform], ['audit', 'Audit log', () => can('audit.read'), audit], ['health', 'System health', () => true, health]];
export default async function admin(root, { id }) {
  const open = TABS.filter((t) => t[2]()), tab = open.find((t) => t[0] === id) || (id ? null : open[0]);
  const body = document.createElement('div');
  body.className = 'view';
  mount(root, [head('System Administration', 'Log sources, people, settings and the health of this server.'), tabs(open.map((t) => [`#/admin/${t[0]}`, t[1]]), `#/admin/${tab?.[0]}`)]);
  root.append(body);
  if (!tab) { mount(body, html`<section class="panel">${empty('Your role cannot open this page', 'Ask an administrator if you need access.')}</section>`); return null; }
  return tab[3](body);
}
