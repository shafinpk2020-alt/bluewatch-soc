const state = {
  csrfToken: '',
  user: {
    admin_id: 0,
    username: '',
    display_name: '',
    role: 'viewer',
    last_login_utc: ''
  },
  pending: {
    eventId: null,
    alertId: null,
    incidentId: null,
    ip: null,
    eventQuery: ''
  }
};

export const setCsrf = (value) => { state.csrfToken = String(value || ''); };
export const getCsrf = () => state.csrfToken;

export const setUser = (user) => {
  state.user = {
    admin_id: Number(user?.admin_id || 0),
    username: String(user?.username || ''),
    display_name: String(user?.display_name || user?.username || ''),
    role: String(user?.role || 'viewer'),
    last_login_utc: String(user?.last_login_utc || '')
  };
};

export const getUser = () => state.user;
export const getUsername = () => state.user.username;
export const getRole = () => state.user.role;
export const isAdmin = () => state.user.role === 'admin';
export const canMutate = () => state.user.role === 'admin' || state.user.role === 'analyst';

export const setPendingTarget = (key, value) => {
  state.pending[key] = value;
};

export const consumePendingTarget = (key) => {
  const value = state.pending[key];
  state.pending[key] = key === 'eventQuery' ? '' : null;
  return value;
};
