import { getCsrf } from './store.js';

export async function requestJson(url, options = {}) {
  const headers = { Accept: 'application/json', ...(options.headers || {}) };
  let response;
  try { response = await fetch(url, { credentials: 'same-origin', ...options, headers }); } catch { throw new Error('BlueWatch could not be reached. Check that the server is running.'); }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && !url.includes('/login')) window.location.assign('/login.html');
    const error = new Error(data.error || 'The request could not be completed.');
    error.data = data;
    throw error;
  }
  return data;
}
const send = (method) => (url, payload = {}) => requestJson(url, { method, headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrf() }, body: JSON.stringify(payload) });
export const postJson = send('POST');
export const patchJson = send('PATCH');
export const deleteJson = send('DELETE');
export const postText = (url, body) => requestJson(url, { method: 'POST', headers: { 'Content-Type': 'text/plain', 'X-CSRF-Token': getCsrf() }, body });
/** GET with empty parameters left out. */
export const get = (url, params = {}) => {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined));
  return requestJson(`${url}${q.size ? `?${q}` : ''}`);
};
