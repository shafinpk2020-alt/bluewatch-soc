'use strict';

const path = require('node:path');
require('dotenv').config({ path: path.resolve(__dirname, '..', '.env') });

const root = path.resolve(__dirname, '..');
module.exports = {
  root,
  publicDir: path.join(root, 'public'),
  databaseFile: path.resolve(root, process.env.DB_FILE || './data/bluewatch.sqlite'),
  host: process.env.HOST || '127.0.0.1',
  port: Number(process.env.PORT || 3000),
  nodeEnv: process.env.NODE_ENV || 'development',
  sessionSecret: process.env.SESSION_SECRET || '',
  sessionCookieSecure: process.env.COOKIE_SECURE === 'true'
};
