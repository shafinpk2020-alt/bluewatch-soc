import { requestJson, postJson } from '../api.js';
import { isAdmin, canMutate, getUser } from '../store.js';
import { esc, dateText, toast } from '../ui.js';
import { refreshTopbarStatus } from '../app.js';

export async function loadSettings() {
  const root = document.getElementById('view-settings');
  if (!root) return;

  if (!root.dataset.rendered) {
    const adminUser = isAdmin();
    const user = getUser();
    root.innerHTML = `
      <div class="page-heading">
        <div>
          <p class="eyebrow">DETECTION ENGINE &amp; OPERATOR SECURITY</p>
          <h1>Settings</h1>
          <p class="muted">Configure Python sliding-window analyzer thresholds, trigger scans, and manage your operator password.</p>
        </div>
      </div>

      <div class="settings-grid">
        <article class="panel">
          <div class="panel-heading">
            <div><h2>Python Analyzer Rule</h2><p class="muted">Controls brute-force sliding-window detection in <code>analyzer.py</code>.</p></div>
            ${adminUser ? '<span class="badge origin-python_analyzer">Admin Editable</span>' : '<span class="badge sev-info">Read-Only</span>'}
          </div>
          <form id="setRuleForm" class="stack-form">
            <div class="two-fields">
              <div>
                <label for="setThreshold">Failure threshold (3–100 attempts)</label>
                <input id="setThreshold" type="number" min="3" max="100" required ${adminUser ? '' : 'disabled'}>
              </div>
              <div>
                <label for="setWindow">Sliding window (1–120 minutes)</label>
                <input id="setWindow" type="number" min="1" max="120" required ${adminUser ? '' : 'disabled'}>
              </div>
            </div>
            <p class="form-hint">Severity bands: Low = 1× threshold · Medium = 2× threshold · High = 3× threshold · Critical display band = ≥15 failures.</p>
            <div class="action-group mt-12">
              ${adminUser ? '<button class="button button-primary" type="submit">Save Detection Rule</button>' : ''}
              ${canMutate() ? '<button class="button button-secondary" id="setRunScanBtn" type="button">⌖ Run Analyzer Now</button>' : ''}
            </div>
            <p id="setRuleMsg" class="form-message" role="status"></p>
          </form>

          <div class="kv-grid mt-16">
            <div class="kv-box"><span>Last Successful Run</span><strong class="mono" id="setLastRun">Not run yet</strong></div>
            <div class="kv-box"><span>CLI Equivalent</span><strong class="mono">py analyzer.py</strong></div>
          </div>
        </article>

        <article class="panel">
          <div class="panel-heading">
            <div><h2>Operator Security &amp; Password</h2><p class="muted">Signed in as <strong class="mono">${esc(user.username)}</strong> (${esc(user.role)})</p></div>
          </div>
          <form id="setPwdForm" class="stack-form">
            <div><label for="pwdCurrent">Current password</label><input id="pwdCurrent" type="password" autocomplete="current-password" required></div>
            <div><label for="pwdNew">New password (12–200 characters)</label><input id="pwdNew" type="password" autocomplete="new-password" minlength="12" maxlength="200" required></div>
            <div><label for="pwdConfirm">Confirm new password</label><input id="pwdConfirm" type="password" autocomplete="new-password" minlength="12" maxlength="200" required></div>
            <button class="button button-secondary mt-12" type="submit">Update Password</button>
            <p id="setPwdMsg" class="form-message" role="status"></p>
          </form>

          <div class="notice notice-info mt-16">
            <strong>Active Security Controls:</strong> Salted <span class="mono">scrypt</span> password hashing, HttpOnly &amp; SameSite=Lax cookies, CSRF token verification, sign-in rate limiting, parameterized SQLite queries, and strict CSP headers.
          </div>
        </article>
      </div>`;

    document.getElementById('setRuleForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('setRuleMsg');
      msg.textContent = '';
      msg.classList.remove('is-error');
      try {
        const res = await postJson('/api/settings', {
          threshold: Number(document.getElementById('setThreshold').value),
          window_minutes: Number(document.getElementById('setWindow').value)
        });
        msg.textContent = res.message;
        toast(res.message);
      } catch (err) {
        msg.textContent = err.message;
        msg.classList.add('is-error');
      }
    });

    document.getElementById('setRunScanBtn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const res = await postJson('/api/threats/scan', {});
        toast(res.message);
        await Promise.all([fetchSettings(), refreshTopbarStatus()]);
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('setPwdForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('setPwdMsg');
      msg.textContent = '';
      msg.classList.remove('is-error');
      const cur = document.getElementById('pwdCurrent').value;
      const next = document.getElementById('pwdNew').value;
      const conf = document.getElementById('pwdConfirm').value;
      if (next !== conf) {
        msg.textContent = 'New passwords do not match.';
        msg.classList.add('is-error');
        return;
      }
      try {
        const res = await postJson('/api/auth/password', { current_password: cur, new_password: next });
        e.currentTarget.reset();
        msg.textContent = res.message;
        toast(res.message);
      } catch (err) {
        msg.textContent = err.message;
        msg.classList.add('is-error');
      }
    });

    root.dataset.rendered = '1';
  }

  await fetchSettings();
}

async function fetchSettings() {
  try {
    const data = await requestJson('/api/settings');
    const s = data.settings || {};
    document.getElementById('setThreshold').value = s.threshold;
    document.getElementById('setWindow').value = s.window_minutes;
    document.getElementById('setLastRun').textContent = s.last_analyzer_run_utc ? `${dateText(s.last_analyzer_run_utc, true)} UTC` : 'Not run yet';
  } catch (err) {
    toast(err.message, true);
  }
}
