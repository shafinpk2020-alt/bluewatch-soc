'use strict';

// Fixed one-minute windows kept in memory. Suitable for the single-process deployment BlueWatch targets.
function rateLimit({ max, key = (req) => req.ip, message = 'Too many requests. Wait a minute and try again.' }) {
  const hits = new Map();
  const timer = setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (v.reset <= now) hits.delete(k); }, 60000);
  timer.unref();
  return (req, res, next) => {
    const now = Date.now();
    const id = String(key(req));
    let row = hits.get(id);
    if (!row || row.reset <= now) { row = { count: 0, reset: now + 60000 }; hits.set(id, row); }
    row.count += 1;
    if (row.count > max) {
      res.set('Retry-After', String(Math.ceil((row.reset - now) / 1000)));
      return res.status(429).json({ error: message });
    }
    next();
  };
}
module.exports = { rateLimit };
