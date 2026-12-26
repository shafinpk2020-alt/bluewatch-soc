'use strict';

const fs = require('node:fs');
const net = require('node:net');
const config = require('../config');

// Country lookup. Real addresses are only located from a CSV the operator supplies (GEOIP_CSV: start_ip,end_ip,country).
// Documentation addresses (RFC 5737) get a fixed fictional country, and only on events flagged as simulated.
const toInt = (ip) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
const DEMO = { '192.0.2.': ['BR', 'VN', 'NL', 'US'], '198.51.100.': ['RU', 'CN', 'DE', 'IN'], '203.0.113.': ['US', 'GB', 'RO', 'ID'] };
let ranges = null;

function load() {
  ranges = [];
  if (!config.geoIpCsv) return;
  try {
    for (const line of fs.readFileSync(config.geoIpCsv, 'utf8').split('\n')) {
      const [start, end, country] = line.replace(/["\r]/g, '').split(',');
      if (net.isIPv4(start || '') && net.isIPv4(end || '') && /^[A-Z]{2}$/.test(country || '') && country !== 'ZZ') ranges.push([toInt(start), toInt(end), country]);
    }
    ranges.sort((a, b) => a[0] - b[0]);
  } catch (error) { console.error('[BlueWatch] GEOIP_CSV could not be read:', error.message); }
}
function isPublic(ip) {
  if (!net.isIP(ip || '')) return false;
  if (net.isIPv6(ip)) return /^[23]/.test(ip) && !/^2001:0?db8/i.test(ip);
  return !/^(0|10|127|22[4-9]|2[3-5]\d)\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^169\.254\.|^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|^192\.0\.[02]\.|^198\.51\.100\.|^203\.0\.113\.|^198\.1[89]\./.test(ip);
}
function country(ip, origin) {
  if (!ip) return null;
  if (origin === 'simulated') {
    const prefix = Object.keys(DEMO).find((p) => ip.startsWith(p));
    if (prefix) return DEMO[prefix][Math.floor(Number(ip.split('.')[3]) / 64)];
  }
  if (!net.isIPv4(ip) || !isPublic(ip)) return null;
  if (!ranges) load();
  const target = toInt(ip);
  let low = 0, high = ranges.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (target < ranges[mid][0]) high = mid - 1; else if (target > ranges[mid][1]) low = mid + 1; else return ranges[mid][2];
  }
  return null;
}
function status() { if (!ranges) load(); return { configured: Boolean(config.geoIpCsv), ranges: ranges.length }; }
module.exports = { country, isPublic, status };
