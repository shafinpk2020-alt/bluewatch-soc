const state = { csrfToken: '', user: { admin_id: 0, username: '', display_name: '', role: 'viewer', role_label: 'Viewer', permissions: [] } };

export const setCsrf = (value) => { state.csrfToken = String(value || ''); };
export const getCsrf = () => state.csrfToken;
export const setUser = (user) => {
  state.user = { admin_id: Number(user?.admin_id || 0), username: String(user?.username || ''), display_name: String(user?.display_name || user?.username || ''), role: String(user?.role || 'viewer'), role_label: String(user?.role_label || user?.role || 'viewer'), permissions: user?.permissions || [] };
};
export const getUser = () => state.user;
/** Only decides what to show. The server checks every permission again. */
export const can = (permission) => state.user.permissions.includes(permission);

/** Which data the console shows: '' (all), 'collected' or 'simulated'. */
export const getOrigin = () => { try { const v = localStorage.getItem('bw-origin'); return ['collected', 'simulated'].includes(v) ? v : ''; } catch { return ''; } };
export const setOrigin = (value) => { try { localStorage.setItem('bw-origin', value); } catch { /* storage is blocked: the choice lasts until reload */ } };
