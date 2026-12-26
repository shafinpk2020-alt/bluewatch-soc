import { esc, num } from './ui.js';

/* SVG charts. Colours are CSS classes, so light and dark mode need no redraw. */
const redraws = new WeakMap();
const observer = new ResizeObserver((entries) => entries.forEach((e) => { const r = redraws.get(e.target); if (r && Math.abs(r.width - e.contentRect.width) > 1) { r.width = e.contentRect.width; r.draw(); } }));
function responsive(el, draw) {
  if (!el) return;
  redraws.set(el, { width: el.clientWidth, draw: () => { if (el.clientWidth) draw(el.clientWidth); } });
  observer.observe(el);
  redraws.get(el).draw();
}
let tip;
function showTip(event, lines) {
  if (!tip) { tip = document.createElement('div'); tip.className = 'tip'; document.body.append(tip); }
  tip.replaceChildren(...lines.map(([text, cls]) => { const row = document.createElement('div'); if (cls) { const k = document.createElement('i'); k.className = `key ${cls}`; row.append(k); } row.append(text); return row; }));
  tip.hidden = false;
  const box = tip.getBoundingClientRect();
  tip.style.left = `${Math.max(6, Math.min(innerWidth - box.width - 6, event.clientX + 14))}px`;
  tip.style.top = `${event.clientY - box.height - 12 < 6 ? event.clientY + 16 : event.clientY - box.height - 12}px`;
}
export const hideTip = () => { if (tip) tip.hidden = true; };
function niceMax(value) {
  if (value <= 4) return 4;
  const base = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 4, 5, 10].map((m) => m * base).find((m) => m >= value && Number.isInteger(m / 4)) || 10 * base;
}
const compact = (n) => (n >= 1e6 ? `${+(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${+(n / 1e3).toFixed(1)}K` : num(n));
export const legend = (el, series) => { if (el) el.innerHTML = series.map((s) => `<span><i class="key ${s.cls}"></i>${esc(s.label)}</span>`).join(''); };

/** Lines share one axis; the first series is drawn as a soft area. A second measure gets its own chart. */
export function lineChart(el, { labels, titles = labels, series, height = 200 }) {
  responsive(el, (width) => {
    const L = 44, R = 12, T = 10, B = 24, w = width - L - R, h = height - T - B, n = labels.length;
    const max = niceMax(Math.max(0, ...series.flatMap((s) => s.values)));
    const x = (i) => L + (n > 1 ? (i / (n - 1)) * w : w / 2), y = (v) => T + h - (v / max) * h;
    const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(w / 80))));
    const grid = [0, 1, 2, 3, 4].map((i) => { const v = (max / 4) * i; return `<line class="${i ? 'grid' : 'axis'}" x1="${L}" x2="${L + w}" y1="${y(v)}" y2="${y(v)}"/><text class="tick" x="${L - 8}" y="${y(v) + 4}" text-anchor="end">${compact(v)}</text>`; }).join('');
    const ticks = labels.map((l, i) => (i % every === 0 ? `<text class="tick" x="${x(i)}" y="${height - 6}" text-anchor="${i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle'}">${esc(l)}</text>` : '')).join('');
    const line = (s) => s.values.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join('');
    el.innerHTML = `<svg width="${width}" height="${height}" role="img" aria-label="${esc(series.map((s) => `${s.label}: ${num(s.values.reduce((a, b) => a + b, 0))} in total`).join('. '))}">${grid}${ticks}
      ${n ? `<path class="area ${series[0].cls}" d="${line(series[0])}L${x(n - 1)} ${T + h}L${x(0)} ${T + h}Z"/>` : ''}${series.map((s) => `<path class="line ${s.cls}" d="${line(s)}"/>`).join('')}
      <g class="cross" visibility="hidden"><line class="axis" y1="${T}" y2="${T + h}"/>${series.map((s) => `<circle class="dot ${s.cls}" r="4"/>`).join('')}</g><rect x="${L}" y="${T}" width="${Math.max(0, w)}" height="${h}" fill="transparent"/></svg>`;
    const cross = el.querySelector('.cross'), hit = el.querySelector('rect');
    hit.onpointermove = (e) => {
      const i = Math.max(0, Math.min(n - 1, Math.round(((e.clientX - hit.getBoundingClientRect().left) / w) * (n - 1))));
      cross.setAttribute('visibility', 'visible');
      const rule = cross.querySelector('line'); rule.setAttribute('x1', x(i)); rule.setAttribute('x2', x(i));
      cross.querySelectorAll('circle').forEach((c, k) => { c.setAttribute('cx', x(i)); c.setAttribute('cy', y(series[k].values[i])); });
      showTip(e, [[titles[i]], ...series.map((s) => [`${s.label}: ${num(s.values[i])}`, s.cls])]);
    };
    hit.onpointerleave = () => { cross.setAttribute('visibility', 'hidden'); hideTip(); };
  });
}
export function columnChart(el, { labels, titles = labels, values, label, cls = 'c1', height = 90 }) {
  responsive(el, (width) => {
    const L = 44, R = 12, T = 8, B = 20, w = width - L - R, h = height - T - B, n = labels.length, slot = w / Math.max(1, n), bar = Math.max(2, Math.min(24, slot - 2));
    const max = niceMax(Math.max(0, ...values)), every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(w / 80))));
    const bars = values.map((v, i) => { const bh = (v / max) * h, r = Math.min(4, bar / 2, bh), x = L + i * slot + (slot - bar) / 2, y = T + h - bh; return v ? `<path class="fill ${cls}" d="M${x} ${T + h}V${y + r}Q${x} ${y} ${x + r} ${y}H${x + bar - r}Q${x + bar} ${y} ${x + bar} ${y + r}V${T + h}Z"/>` : ''; }).join('');
    el.innerHTML = `<svg width="${width}" height="${height}" role="img" aria-label="${esc(label)}: ${num(values.reduce((a, b) => a + b, 0))} in total"><line class="grid" x1="${L}" x2="${L + w}" y1="${T}" y2="${T}"/><line class="axis" x1="${L}" x2="${L + w}" y1="${T + h}" y2="${T + h}"/><text class="tick" x="${L - 8}" y="${T + 4}" text-anchor="end">${compact(max)}</text><text class="tick" x="${L - 8}" y="${T + h + 4}" text-anchor="end">0</text>${bars}${labels.map((l, i) => (i % every === 0 ? `<text class="tick" x="${L + i * slot + slot / 2}" y="${height - 4}" text-anchor="middle">${esc(l)}</text>` : '')).join('')}<rect x="${L}" y="0" width="${Math.max(0, w)}" height="${height}" fill="transparent"/></svg>`;
    const hit = el.querySelector('rect');
    hit.onpointermove = (e) => { const i = Math.max(0, Math.min(n - 1, Math.floor((e.clientX - hit.getBoundingClientRect().left) / slot))); showTip(e, [[titles[i]], [`${label}: ${num(values[i])}`, cls]]); };
    hit.onpointerleave = hideTip;
  });
}
/** Labelled bars as plain HTML: the value is always printed, so no tooltip or legend is needed. */
export function barList(el, items, none = 'No data in this period.') {
  if (!el) return;
  const max = Math.max(1, ...items.map((i) => i.value));
  el.innerHTML = items.length ? `<ul class="bars">${items.map((i) => `<li>${i.href ? `<a href="${esc(i.href)}">` : '<div>'}<span class="bar-label">${i.sev ? `<i class="dot-sev sev-${esc(i.sev)}"></i>` : ''}${esc(i.label)}</span><span class="bar-value">${num(i.value)}</span><span class="bar-track"><i class="${i.sev ? `fill-${esc(i.sev)}` : ''}" data-v="${(i.value / max) * 100}"></i></span>${i.href ? '</a>' : '</div>'}</li>`).join('')}</ul>` : `<div class="empty">${esc(none)}</div>`;
  el.querySelectorAll('[data-v]').forEach((b) => { b.style.width = `${b.dataset.v}%`; });
}
let world;
export async function worldMap(el, countries) {
  if (!el) return;
  world ||= fetch('/data/world.json').then((r) => { if (!r.ok) throw new Error('map'); return r.json(); });
  let data;
  try { data = await world; } catch { world = null; el.textContent = 'The map could not be loaded.'; return; }
  const by = new Map(data.countries.map((c) => [c.c, c])), max = Math.max(1, ...countries.map((c) => c.events));
  const spots = countries.filter((c) => by.has(c.country)).sort((a, b) => b.events - a.events);
  el.innerHTML = `<svg viewBox="0 0 ${data.width} ${data.height}" role="img" aria-label="Event sources by country">${data.countries.map((c) => `<path class="land" d="${c.d}"/>`).join('')}${spots.map((c, i) => `<circle class="spot" data-i="${i}" cx="${by.get(c.country).x}" cy="${by.get(c.country).y}" r="${(7 + 17 * Math.sqrt(c.events / max)).toFixed(1)}"/>`).join('')}</svg>`;
  el.querySelectorAll('.spot').forEach((s) => { const c = spots[s.dataset.i]; s.onpointermove = (e) => showTip(e, [[by.get(c.country).n], [`Events: ${num(c.events)}`], [`Failed or denied: ${num(c.failures)}`], [`Source addresses: ${num(c.sources)}`], ...(c.simulated ? [[`Simulated: ${num(c.simulated)}`]] : [])]); s.onpointerleave = hideTip; });
}
export const countryName = (code) => { try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(code) || code; } catch { return code; } };
