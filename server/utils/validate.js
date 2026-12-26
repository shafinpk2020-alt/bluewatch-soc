'use strict';

const net = require('node:net');

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; this.expose = true; }
}
const fail = (message, status = 422) => { throw new ApiError(status, message); };
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F]/;

function text(value, label, { min = 1, max = 250, optional = false, pattern } = {}) {
  if (value === undefined || value === null || value === '') {
    if (optional || min === 0) return null;
    fail(`${label} is required.`);
  }
  if (typeof value !== 'string') fail(`${label} must be text.`);
  const clean = value.trim();
  const length = Array.from(clean).length;
  if (!length && optional) return null;
  if (length < min || length > max) fail(`${label} must contain ${min}-${max} characters.`);
  if (CONTROL.test(clean)) fail(`${label} contains unsupported characters.`);
  if (pattern && !pattern.test(clean)) fail(`${label} is not in a supported format.`);
  return clean;
}
function oneOf(value, label, list, fallback) {
  if ((value === undefined || value === null || value === '') && fallback !== undefined) return fallback;
  if (!list.includes(value)) fail(`${label} must be one of: ${list.join(', ')}.`);
  return value;
}
function integer(value, label, min, max, fallback) {
  if ((value === undefined || value === null || value === '') && fallback !== undefined) return fallback;
  const number = Number(value);
  if (!Number.isInteger(number) || number < min || number > max) fail(`${label} must be a whole number between ${min} and ${max}.`);
  return number;
}
function id(value, label = 'Record') {
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < 1) fail(`${label} not found.`, 404);
  return number;
}
function ip(value, label = 'IP address', optional = false) {
  const clean = text(value, label, { max: 45, optional });
  if (clean && !net.isIP(clean)) fail(`${label} must be a valid IPv4 or IPv6 address.`);
  return clean;
}
function json(value, fallback) { try { return JSON.parse(value); } catch { return fallback; } }

module.exports = { ApiError, fail, text, oneOf, integer, id, ip, json };
