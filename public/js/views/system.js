import { get, postJson, postText, deleteJson } from '../api.js';
import { can } from '../store.js';
import { $, html, mount, wire, panel, kpi, table, select, field, area, openModal, toast, empty, tag, when, ago, num, bytes, kv, notice, words, originTag, pager, icon } from '../ui.js';

const FORMATS = { windows_security: 'Event Viewer XML or CSV export, or JSON', linux_auth: 'auth.log or secure, including sshd and sudo', web_access: 'Apache or Nginx access log', firewall: 'UFW, iptables or Windows Firewall log', application: 'Text with a timestamp and level, or JSON lines', authentication: 'JSON or CSV sign-in records', network: 'Suricata EVE, Zeek conn or JSON flow records' };
export async function sources(root) {
  const [{ sources: types }, keys] = await Promise.all([get('/api/ingest/sources'), can('key.manage') ? get('/api/soc/admin/keys') : null]);
  const url = location.origin;
  mount(root, [html`<div class="grid-2">
      ${panel('Upload logs', html`<form class="stack" data-form="upload"><div class="fields">${select('type', 'Log type', types.map((t) => [t.id, t.name]), 'linux_auth', 'type')}${select('origin', 'This data is', [['collected', 'Collected from a real system'], ['simulated', 'Simulated or sample data']])}</div><p class="muted" id="format"></p>
        <label class="field"><span>File, up to 5 MB</span><input type="file" name="file"></label>${area('text', 'Or paste log lines', '', 'rows="5" class="query" spellcheck="false"')}<div class="fields">${field('hostname', 'Host name, if the log has none', { maxlength: 128 })}${field('offset', 'Time zone of the log, minutes from UTC', { type: 'number', min: -720, max: 840, value: 0 })}</div><div><button class="btn btn-primary" type="submit">${icon('upload')}Upload</button></div></form><div id="result"></div>`, { note: 'Sending the same file twice does not store its events twice' })}
      <div class="stack">${keys && panel('Ingestion keys', html`<div id="keys"></div>`, { note: 'Each agent or script needs a key. A key can send logs and nothing else.', actions: html`<button class="btn btn-sm" type="button" data-act="newKey">Create key</button>` })}
        ${panel('Endpoint agent', html`<div class="stack"><p>The agent reports whether a host is online and can follow its log files. It only reads. It needs Node.js 20 or later.</p><pre>$env:BLUEWATCH_URL='${url}'; $env:BLUEWATCH_KEY='your key'; node agent/bluewatch-agent.js --windows-security</pre><pre>BLUEWATCH_URL=${url} BLUEWATCH_KEY='your key' node agent/bluewatch-agent.js --tail linux_auth=/var/log/auth.log</pre></div>`)}</div></div>`,
    html`<div id="batches"></div>`]);
  const format = () => { $(root, '#format').textContent = FORMATS[$(root, 'select[name="type"]').value]; };
  async function lists() {
    const { batches } = await get('/api/ingest/batches');
    mount($(root, '#batches'), panel('Received batches', table(['Received (UTC)', 'Source', 'From', '#Accepted', '#Duplicates', '#Rejected', 'Origin'], batches.map((b) => [when(b.created_at || b.received_at), html`${types.find((t) => t.id === b.source_type)?.name || words(b.source_type)}<small>${b.label}</small>`, b.key_name ? `Key: ${b.key_name}` : b.username || 'System', num(b.accepted), num(b.duplicates), b.rejected ? html`${num(b.rejected)}<small title="${b.errors.map((e) => `Line ${e.line}: ${e.reason}`).join('\n')}">${b.errors[0] ? `Line ${b.errors[0].line}: ${b.errors[0].reason}` : ''}</small>` : 0, originTag(b.data_origin)]), empty('Nothing received yet')), { flush: true }));
    if (!keys) return;
    const k = await get('/api/soc/admin/keys');
    mount($(root, '#keys'), k.keys.length ? html`<ul class="rows">${k.keys.map((x) => html`<li><span><strong>${x.name}</strong><small><span class="mono">${x.key_prefix}…</span> last used ${ago(x.last_used_at)}</small></span>${x.active ? html`<button class="btn btn-sm" type="button" data-act="revoke" data-id="${x.key_id}" data-name="${x.name}">Revoke</button>` : tag('Revoked')}</li>`)}</ul>` : html`<p class="muted">No keys yet.</p>`);
  }
  wire(root, {
    type: format,
    upload: async (v, form) => {
      const file = form.elements.file.files[0], text = file ? await file.text() : v.text;
      if (!text.trim()) throw new Error('Choose a file or paste some log lines.');
      if (new Blob([text]).size > 5 * 1024 * 1024) throw new Error('The file is larger than 5 MB. Split it into smaller files.');
      const q = new URLSearchParams({ origin: v.origin, offset_minutes: v.offset || '0', ...(v.hostname ? { hostname: v.hostname } : {}), label: file ? file.name.slice(0, 80) : 'Pasted text' });
      let r; try { r = await postText(`/api/ingest/${v.type}?${q}`, text); } catch (error) { r = error.data?.errors ? error.data : (() => { throw error; })(); }
      mount($(root, '#result'), html`<div class="stack">${notice(`${num(r.accepted)} accepted, ${num(r.duplicates)} already stored, ${num(r.rejected)} rejected. ${num(r.alerts_created)} new alert(s).`, r.accepted || r.duplicates ? '' : 'tone-bad')}${r.errors?.length > 0 && html`<ul class="rows">${r.errors.slice(0, 8).map((e) => html`<li><span>Line ${e.line}: ${e.reason}</span></li>`)}</ul>`}</div>`);
      if (r.accepted) form.reset(); format(); await lists();
    },
    newKey: () => openModal({ title: 'Create ingestion key', confirm: 'Create key', body: field('name', 'Name', { required: true, minlength: 3, maxlength: 64, placeholder: 'web01 agent' }), onSubmit: async ({ name }) => { const r = await postJson('/api/soc/admin/keys', { name }); await lists(); setTimeout(() => openModal({ title: 'Copy the key now', note: 'It is stored only as a hash and cannot be shown again.', body: html`<pre>${r.key}</pre>` })); } }),
    revoke: (el) => openModal({ title: `Revoke ${el.dataset.name}?`, confirm: 'Revoke key', danger: true, note: 'Anything using this key stops sending logs at once.', onSubmit: async () => { toast((await deleteJson(`/api/soc/admin/keys/${el.dataset.id}`)).message); await lists(); } })
  });
  format(); await lists();
  return lists;
}
export async function audit(root) {
  let q = '', page = 1;
  mount(root, html`<section class="panel"><form class="filters" data-form="find"><label class="field grow"><span>Search action, target or user</span><input name="q" maxlength="100"></label><button class="btn btn-primary" type="submit">Search</button></form><div id="rows"></div></section>`);
  const load = async () => { const d = await get('/api/soc/admin/audit', { q, page }); mount($(root, '#rows'), [table(['Time (UTC)', 'User', 'Action', 'Target', 'Detail'], d.entries.map((a) => [when(a.created_at), a.username || 'System', html`<span class="mono">${a.action}</span>`, html`<span class="mono">${a.target}</span>`, a.detail]), empty('No matching entries')), pager({ ...d, page: d.page }, 'record')]); };
  wire(root, { find: (v) => { q = v.q.trim(); page = 1; return load(); }, page: (el) => { page = Number(el.dataset.page); return load(); } });
  await load();
}
export async function health(root) {
  const load = async () => {
    const [s, a] = await Promise.all([get('/api/system'), get('/api/soc/admin/status')]);
    const up = s.process.uptime_seconds, ok = s.status === 'operational';
    mount(root, [html`<div class="kpis">${kpi('Status', ok ? 'Operational' : 'Degraded', `Database check: ${s.database.quick_check}`, { tone: ok ? 'is-text' : 'is-text is-bad' })}${kpi('Database size', bytes(s.database.bytes), `Journal ${s.database.journal_mode}`)}${kpi('Uptime', up < 3600 ? `${Math.floor(up / 60)} min` : up < 172800 ? `${Math.floor(up / 3600)} h` : `${Math.floor(up / 86400)} d`, `Node ${s.process.node}`)}${kpi('Open consoles', num(a.live_clients), 'Live connections')}</div>`,
      html`<div class="grid-2">${panel('Stored records', html`<ul class="rows">${Object.entries(a.counts).map(([k, v]) => html`<li><span>${words(k)}</span><span>${num(v)}</span></li>`)}${a.origins.map((o) => html`<li><span>Events, ${o.data_origin}</span><span>${num(o.n)}</span></li>`)}</ul>`)}
      ${panel('Integrations', html`<ul class="rows">${a.providers.map((p) => html`<li><span>${p.name}</span>${p.configured ? tag('Key set', 'tone-good') : tag('Not configured')}</li>`)}<li><span>IP location file</span>${a.geoip.configured ? (a.geoip.ranges ? tag(`${num(a.geoip.ranges)} ranges`, 'tone-good') : tag('Could not be read', 'tone-bad')) : tag('Not configured')}</li><li><span>Firewall, directory, EDR</span>${tag('Not available')}</li></ul>`)}</div>`,
      panel('Runtime', kv([['Listening on', `${s.process.host}:${s.process.port}`], ['Database file', s.database.file_name], ['Foreign keys', s.database.foreign_keys ? 'On' : 'Off'], ['Sessions', 'Stored in SQLite, hashed'], ['Python analyzer last run', s.analyzer.last_analyzer_run_utc ? when(s.analyzer.last_analyzer_run_utc) : 'Never'], ['Event retention', a.retention_days ? `${a.retention_days} days` : 'Kept until deleted']]))]);
  };
  await load();
  return load;
}
