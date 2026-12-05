let toastTimer = null;

export const esc = (value) =>
  String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  })[ch]);

export function toast(message, isError = false) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = message;
  el.classList.toggle('error', Boolean(isError));
  el.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('visible'), 3600);
}

export function dateText(value, seconds = false) {
  if (!value) return '—';
  const date = new Date(`${String(value).replace(' ', 'T')}Z`);
  if (Number.isNaN(date.getTime())) return esc(value);
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: 'UTC',
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    ...(seconds ? { second: '2-digit' } : {})
  }).format(date);
}

export function shortHour(value) {
  if (!value) return '';
  return String(value).slice(11, 16);
}

export function sevBadge(band) {
  const safe = esc(String(band || 'info').toLowerCase());
  return `<span class="badge badge-dot sev-${safe}">${safe}</span>`;
}

export function outcomeBadge(outcome) {
  const safe = esc(String(outcome || 'failure').toLowerCase());
  return `<span class="badge outcome-${safe}">${safe}</span>`;
}

export function statusBadge(status) {
  const safe = esc(String(status || 'new').toLowerCase());
  const label = safe === 'reviewing' ? 'acknowledged' : safe;
  return `<span class="badge status-${safe}">${esc(label)}</span>`;
}

export function originBadge(origin) {
  const raw = String(origin || 'local_sqlite');
  const labels = {
    sample_data: 'Sample Data',
    demo_simulator: 'Simulator',
    python_analyzer: 'Python Analyzer',
    local_sqlite: 'Local SQLite'
  };
  const safeClass = esc(raw.replace(/[^a-z0-9_-]/gi, '_'));
  return `<span class="badge origin-${safeClass}">${esc(labels[raw] || raw)}</span>`;
}

export function scoreBar(score) {
  const val = Math.max(0, Math.min(100, Number(score) || 0));
  const cls = val >= 80 ? 'critical' : val >= 50 ? 'high' : '';
  return `<div class="score-wrap"><div class="score-bar"><div class="score-fill ${cls}" data-w="${val}"></div></div><span class="mono">${val}</span></div>`;
}

export function applyDynamicBars(root = document) {
  root.querySelectorAll('.score-fill[data-w]').forEach((el) => {
    el.style.width = `${Number(el.dataset.w || 0)}%`;
  });
}

export function closeModal() {
  const root = document.getElementById('modalRoot');
  if (root) root.innerHTML = '';
}

export function openModal({ eyebrow, title, subtitle, bodyHtml, confirmLabel = 'Confirm', confirmClass = 'button-primary', onConfirm }) {
  const root = document.getElementById('modalRoot');
  if (!root) return;
  root.innerHTML = `
    <div class="modal-backdrop" id="activeModalBackdrop">
      <section class="modal-card" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
        <button class="modal-close" id="modalCloseBtn" type="button" aria-label="Close">×</button>
        ${eyebrow ? `<p class="eyebrow">${esc(eyebrow)}</p>` : ''}
        <h2 id="modalTitle">${esc(title)}</h2>
        ${subtitle ? `<p class="muted mb-12">${esc(subtitle)}</p>` : ''}
        <div id="modalBody">${bodyHtml}</div>
        <div class="modal-actions">
          <button class="button button-secondary" id="modalCancelBtn" type="button">Cancel</button>
          ${onConfirm ? `<button class="button ${confirmClass}" id="modalConfirmBtn" type="button">${esc(confirmLabel)}</button>` : ''}
        </div>
      </section>
    </div>`;

  const backdrop = document.getElementById('activeModalBackdrop');
  document.getElementById('modalCloseBtn')?.addEventListener('click', closeModal);
  document.getElementById('modalCancelBtn')?.addEventListener('click', closeModal);
  backdrop?.addEventListener('click', (e) => {
    if (e.target === backdrop) closeModal();
  });

  const confirmBtn = document.getElementById('modalConfirmBtn');
  if (confirmBtn && onConfirm) {
    confirmBtn.addEventListener('click', async () => {
      confirmBtn.disabled = true;
      try {
        await onConfirm(closeModal);
      } finally {
        if (document.body.contains(confirmBtn)) confirmBtn.disabled = false;
      }
    });
  }
}

export function closeDrawer() {
  const root = document.getElementById('drawerRoot');
  if (root) root.innerHTML = '';
}

export function openDrawer({ eyebrow, title, subtitle, bodyHtml }) {
  const root = document.getElementById('drawerRoot');
  if (!root) return;
  root.innerHTML = `
    <div class="drawer-backdrop" id="activeDrawerBackdrop">
      <aside class="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="drawerTitle">
        <div class="drawer-header">
          <div>
            ${eyebrow ? `<p class="eyebrow">${esc(eyebrow)}</p>` : ''}
            <h2 id="drawerTitle">${esc(title)}</h2>
            ${subtitle ? `<p class="muted">${esc(subtitle)}</p>` : ''}
          </div>
          <button class="drawer-close" id="drawerCloseBtn" type="button" aria-label="Close panel">×</button>
        </div>
        <div id="drawerBody">${bodyHtml}</div>
      </aside>
    </div>`;

  const backdrop = document.getElementById('activeDrawerBackdrop');
  document.getElementById('drawerCloseBtn')?.addEventListener('click', closeDrawer);
  backdrop?.addEventListener('click', (e) => {
    if (e.target === backdrop) closeDrawer();
  });
  return document.getElementById('drawerBody');
}
