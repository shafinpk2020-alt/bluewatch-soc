import { getCsrf } from './store.js';

export async function requestJson(url, options = {}) {
  const headers = { Accept: 'application/json', ...(options.headers || {}) };
  const response = await fetch(url, { credentials: 'same-origin', ...options, headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && !url.includes('/login')) {
      window.location.assign('/login.html');
    }
    throw new Error(data.error || 'The request could not be completed.');
  }
  return data;
}

export function postJson(url, payload = {}) {
  return requestJson(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrf() },
    body: JSON.stringify(payload)
  });
}

export function patchJson(url, payload = {}) {
  return requestJson(url, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrf() },
    body: JSON.stringify(payload)
  });
}
