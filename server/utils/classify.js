'use strict';

const CRITICAL_FAILURES = 15;
const ROLES = ['admin', 'l3_analyst', 'l2_analyst', 'l1_analyst', 'analyst', 'viewer'];
const INCIDENT_STATUSES = ['new', 'investigating', 'escalated', 'resolved', 'closed'];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];

function boundedDays(raw) {
  const requested = Number.parseInt(raw, 10);
  return [1, 7, 30, 90].includes(requested) ? requested : 30;
}

function displayBand(severity, failureCount) {
  if (severity === 'high' && Number(failureCount) >= CRITICAL_FAILURES) return 'critical';
  if (severity === 'high' || severity === 'medium' || severity === 'low') return severity;
  return 'low';
}

function threatScore(failureCount, threshold) {
  const denom = Math.max(1, Number(threshold) || 5) * 3;
  return Math.max(0, Math.min(100, Math.round((Number(failureCount) || 0) / denom * 100)));
}

function addressContext(ip) {
  const value = String(ip || '');
  if (/^192\.0\.2\./.test(value) || /^198\.51\.100\./.test(value) || /^203\.0\.113\./.test(value)) {
    return 'Documentation range (RFC 5737). This is not a geographic location.';
  }
  if (value === '127.0.0.1' || value === '::1') return 'Loopback address on this computer.';
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(value) || value.startsWith('fc') || value.startsWith('fd')) {
    return 'Private or local address. Geographic location is not available.';
  }
  return 'Geographic location is unavailable. No geolocation provider is configured.';
}

module.exports = {
  CRITICAL_FAILURES,
  ROLES,
  INCIDENT_STATUSES,
  SEVERITIES,
  boundedDays,
  displayBand,
  threatScore,
  addressContext
};
