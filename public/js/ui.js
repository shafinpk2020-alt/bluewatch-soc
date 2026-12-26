import { iconSvg } from './icons.js';

export const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);

/* html`...` escapes every value that is not itself html`...`, so log content can never become markup. */
class Safe { constructor(text) { this.text = text; } toString() { return this.text; } }
const part = (v) => (v === null || v === undefined || v === false || v === true ? '' : v instanceof Safe ? v.text : Array.isArray(v) ? v.map(part).join('') : esc(v));
export const html = (strings, ...values) => new Safe(strings.reduce((out, s, i) => out + s + (i < values.length ? part(values[i]) : ''), ''));
export const icon = (name) => new Safe(iconSvg(name));
export const $ = (root, selector) => root.querySelector(selector);

export function mount(el, content) {
  if (!el) return el;
  el.innerHTML = part(content);
  el.querySelectorAll('[data-w]').forEach((bar) => { bar.style.width = `${Math.max(0, Math.min(100, Number(bar.dataset.w) || 0))}%`; });
  return el;
}
let toastTimer = null;
export function toast(message, isError = false) {
  const el = document.getElementById('toast');
  if (!el) return;
  // A modal dialog sits above the page, so the message has to move inside it to be seen.
  (document.querySelector('dialog[open]') || document.body).append(el);
  el.textContent = message; el.classList.toggle('error', Boolean(isError)); el.classList.add('visible');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove('visible'), isError ? 6000 : 3800);
}

/* ---------- Interaction: one delegated listener per view ---------- */
async function guarded(control, work) {
  if (control?.disabled) return;
  if (control) control.disabled = true;
  try { await work(); } catch (error) { toast(error.message, true); } finally { if (control) control.disabled = false; }
}
/** Runs handlers[name] for clicks on [data-act=name], changes on [data-change=name] and submits of [data-form=name]. */
export function wire(root, handlers) {
  root.addEventListener('click', (e) => { const el = e.target.closest('[data-act]'); if (el && root.contains(el) && handlers[el.dataset.act]) { e.preventDefault(); guarded(el, () => handlers[el.dataset.act](el, e)); } });
  root.addEventListener('change', (e) => { const el = e.target.closest('[data-change]'); if (el && handlers[el.dataset.change]) guarded(null, () => handlers[el.dataset.change](el, e)); });
  root.addEventListener('submit', (e) => { const el = e.target.closest('[data-form]'); if (!el) return; e.preventDefault(); if (handlers[el.dataset.form]) guarded(el.querySelector('[type="submit"]'), () => handlers[el.dataset.form](Object.fromEntries(new FormData(el)), el)); });
}

/* ---------- Dialogs: native <dialog> handles focus, Escape and the backdrop ---------- */
function openDialog(className, content) {
  const dialog = document.createElement('dialog');
  dialog.className = className;
  mount(dialog, content);
  dialog.addEventListener('close', () => { const t = document.getElementById('toast'); if (t && dialog.contains(t)) document.body.append(t); dialog.remove(); });
  let pressed = null;
  dialog.addEventListener('mousedown', (e) => { pressed = e.target; });
  dialog.addEventListener('click', (e) => { if ((e.target === dialog && pressed === dialog) || e.target.closest('[data-close]')) dialog.close(); });
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}
export function openModal({ title, note, body = '', confirm = 'Save', danger = false, onSubmit }) {
  const dialog = openDialog('modal', html`<form class="stack" method="dialog" data-form="modal">
    <header class="dialog-head"><h2>${title}</h2><button class="icon-btn" type="button" data-close aria-label="Close">${icon('close')}</button></header>
    ${note && html`<p class="muted">${note}</p>`}${body}
    <footer class="dialog-foot"><button class="btn" type="button" data-close>${onSubmit ? 'Cancel' : 'Close'}</button>${onSubmit && html`<button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="submit">${confirm}</button>`}</footer></form>`);
  if (onSubmit) wire(dialog, { modal: async (values, form) => { await onSubmit(values, form); dialog.close(); } });
  return dialog;
}
export function openDrawer({ title, note, body }) {
  return openDialog('drawer', html`<header class="dialog-head"><div><h2>${title}</h2>${note && html`<p class="muted">${note}</p>`}</div><button class="icon-btn" type="button" data-close aria-label="Close">${icon('close')}</button></header><div class="drawer-body stack">${body}</div>`);
}
export const closeDialogs = () => document.querySelectorAll('dialog[open]').forEach((d) => d.close());

/* ---------- Formatting ---------- */
const parse = (value) => new Date(/[zZ]$/.test(value) ? value : `${String(value).replace(' ', 'T')}Z`);
const full = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
export const dateText = (value) => { if (!value) return '—'; const d = parse(value); return Number.isNaN(d.getTime()) ? String(value) : full.format(d); };
export function ago(value) {
  if (!value) return 'never';
  const s = (Date.now() - parse(value).getTime()) / 1000;
  if (Number.isNaN(s)) return String(value);
  if (s < 0) return dateText(value);
  return s < 60 ? 'just now' : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago` : `${Math.floor(s / 86400)} d ago`;
}
export const when = (value) => html`<time class="nowrap" title="${dateText(value)} UTC">${dateText(value).replace(/ (\d{4}),/, ',')}</time>`;
export const num = (n) => Number(n || 0).toLocaleString('en-US');
export const bytes = (n) => { let v = Number(n || 0), u = 0; while (v >= 1024 && u < 4) { v /= 1024; u += 1; } return `${u && v < 10 ? v.toFixed(1) : Math.round(v)} ${['B', 'KB', 'MB', 'GB', 'TB'][u]}`; };
export const duration = (m) => (m === null || m === undefined ? 'n/a' : m < 1 ? '< 1 min' : m < 120 ? `${Math.round(m)} min` : m < 2880 ? `${(m / 60).toFixed(1)} h` : `${(m / 1440).toFixed(1)} d`);
export const words = (value) => { const t = String(value ?? '').replaceAll('_', ' '); return t.charAt(0).toUpperCase() + t.slice(1); };

/* ---------- Shared pieces ---------- */
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const level = (s) => (SEVERITIES.includes(s) ? s : 'info');
export const sev = (s) => html`<span class="sev sev-${level(s)}"><i></i>${words(level(s))}</span>`;
export const tag = (text, tone = '') => html`<span class="tag ${tone}">${text}</span>`;
export const outcome = (o) => tag(words(o), { failure: 'tone-bad', denied: 'tone-bad', success: 'tone-good', allowed: 'tone-good' }[o] || '');
export const status = (s) => tag(words(s), { new: 'tone-warn', acknowledged: 'tone-info', triage: 'tone-info', investigating: 'tone-info', investigation: 'tone-info', containment: 'tone-warn', remediation: 'tone-warn', awaiting_approval: 'tone-warn', resolved: 'tone-good', completed: 'tone-good', online: 'tone-good', done: 'tone-good', offline: 'tone-bad', failed: 'tone-bad', rejected: 'tone-bad' }[s] || '');
export const originTag = (o) => (o === 'simulated' ? html`<span class="tag tone-sim" title="Demonstration data, not a real event">Simulated</span>` : html`<span class="tag" title="Received from a real log source">Collected</span>`);
export const risk = (n) => html`<span class="risk" title="Risk score ${n} of 100"><b>${n}</b><span class="meter"><i data-w="${n}" class="${n >= 85 ? 'm-critical' : n >= 65 ? 'm-high' : ''}"></i></span></span>`;
export const mono = (text, fallback = '—') => (text === null || text === undefined || text === '' ? html`<span class="muted">${fallback}</span>` : html`<span class="mono">${text}</span>`);
export const pivot = (type, value) => (value ? html`<a class="mono ${String(value).length < 40 ? 'nowrap' : ''}" href="#/hunting?pivot=${type}&value=${encodeURIComponent(value)}" title="Correlate this ${type}">${value}</a>` : html`<span class="muted">—</span>`);
export const empty = (title, text = '', action = '') => html`<div class="empty"><strong>${title}</strong>${text && html`<p>${text}</p>`}${action}</div>`;
export const loading = () => html`<div class="empty" role="status">Loading…</div>`;
export const notice = (text, tone = '') => html`<div class="notice ${tone}">${text}</div>`;
export const kv = (pairs) => html`<dl class="kv">${pairs.filter(Boolean).map(([k, v]) => html`<div><dt>${k}</dt><dd>${v === '' || v === null || v === undefined ? '—' : v}</dd></div>`)}</dl>`;
export const head = (title, note, actions = '') => html`<div class="page-head"><div><h1>${title}</h1><p class="muted">${note}</p></div><div class="actions">${actions}</div></div>`;
export const panel = (title, body, { note = '', actions = '', flush = false, cls = '' } = {}) => html`<section class="panel ${cls}"><header class="panel-head"><div><h2>${title}</h2>${note && html`<p class="muted">${note}</p>`}</div><div class="actions">${actions}</div></header><div class="${flush ? 'panel-flush' : 'panel-body'}">${body}</div></section>`;
export const kpi = (label, value, sub, { href = '', tone = '' } = {}) => { const inner = html`<span class="kpi-label">${label}</span><strong class="kpi-value ${tone}">${value}</strong><span class="kpi-sub">${sub}</span>`; return href ? html`<a class="kpi" href="${href}">${inner}</a>` : html`<div class="kpi">${inner}</div>`; };
/** rows: arrays of cells. Headers that start with "#" are right-aligned number columns. */
export const table = (headers, rows, none = 'Nothing to show.') => (rows.length
  ? html`<div class="table-scroll"><table><thead><tr>${headers.map((h) => html`<th class="${h.startsWith('#') ? 'num' : ''}">${h.replace(/^#/, '')}</th>`)}</tr></thead><tbody>${rows.map((r) => html`<tr>${r.map((c, i) => html`<td class="${headers[i]?.startsWith('#') ? 'num' : ''}">${c}</td>`)}</tr>`)}</tbody></table></div>`
  : none instanceof Safe ? none : empty(none));
export const pager = (d, noun) => html`<footer class="pager"><span class="muted">${num(d.total)} ${noun}${d.total === 1 ? '' : 's'}</span><span class="actions"><button class="btn btn-sm" type="button" data-act="page" data-page="${d.page - 1}" ${new Safe(d.page <= 1 ? 'disabled' : '')}>Previous</button><span class="muted">Page ${d.page} of ${d.pages}</span><button class="btn btn-sm" type="button" data-act="page" data-page="${d.page + 1}" ${new Safe(d.page >= d.pages ? 'disabled' : '')}>Next</button></span></footer>`;
export const options = (list, selected) => list.map((o) => { const [v, label] = Array.isArray(o) ? o : [o, words(o)]; return html`<option value="${v}" ${new Safe(String(v) === String(selected ?? '') ? 'selected' : '')}>${label}</option>`; });
export const select = (name, label, list, selected, change = '') => html`<label class="field"><span>${label}</span><select name="${name}" ${new Safe(change ? `data-change="${esc(change)}"` : '')}>${options(list, selected)}</select></label>`;
export const field = (name, label, attrs = {}, hint = '') => html`<label class="field"><span>${label}</span><input name="${name}" ${new Safe(Object.entries(attrs).filter(([, v]) => v !== false && v !== null && v !== undefined).map(([k, v]) => (v === true ? k : `${k}="${esc(v)}"`)).join(' '))}>${hint && html`<small>${hint}</small>`}</label>`;
export const area = (name, label, value = '', attrs = 'rows="4"') => html`<label class="field"><span>${label}</span><textarea name="${name}" ${new Safe(attrs)}>${value}</textarea></label>`;
export const tabs = (list, active) => html`<nav class="tabs" aria-label="Sections">${list.map(([href, label, count]) => html`<a href="${href}" class="${href === active ? 'active' : ''}" ${new Safe(href === active ? 'aria-current="page"' : '')}>${label}${count ? html` <span class="count">${count}</span>` : ''}</a>`)}</nav>`;
export const SEV = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']];
export const PERIODS = [['1', 'Last hour'], ['24', 'Last 24 hours'], ['168', 'Last 7 days'], ['720', 'Last 30 days']];
