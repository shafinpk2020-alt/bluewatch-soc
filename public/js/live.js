// Live updates over server-sent events. The browser reconnects by itself; the indicator always shows the true state.
const listeners = new Set();
export const onLive = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };
export function startLive(setState) {
  setState('connecting');
  const source = new EventSource('/api/soc/stream');
  source.addEventListener('ready', () => setState('live'));
  for (const type of ['events', 'alert', 'incident', 'playbook', 'notification']) source.addEventListener(type, (e) => { const data = JSON.parse(e.data); listeners.forEach((fn) => fn(type, data)); });
  source.onerror = () => { setState('offline'); if (source.readyState === EventSource.CLOSED) setTimeout(() => startLive(setState), 10000); };
}
