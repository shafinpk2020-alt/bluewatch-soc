'use strict';

const path = require('node:path');
require('dotenv').config({ path: path.resolve(__dirname, '..', '.env'), quiet: true });

const root = path.resolve(__dirname, '..');
const env = process.env;
module.exports = {
  root,
  publicDir: path.join(root, 'public'),
  databaseFile: path.resolve(root, env.DB_FILE || './data/bluewatch.sqlite'),
  host: env.HOST || '127.0.0.1',
  port: Number(env.PORT || 3000),
  nodeEnv: env.NODE_ENV || 'development',
  sessionSecret: env.SESSION_SECRET || '',
  sessionCookieSecure: env.COOKIE_SECURE === 'true',
  trustProxy: env.TRUST_PROXY === 'true',
  abuseIpDbKey: (env.ABUSEIPDB_API_KEY || '').trim(),
  otxKey: (env.OTX_API_KEY || '').trim(),
  geoIpCsv: env.GEOIP_CSV ? path.resolve(root, env.GEOIP_CSV) : '',
  rateLimitPerMinute: Math.max(30, Number(env.RATE_LIMIT_PER_MINUTE) || 600)
};
