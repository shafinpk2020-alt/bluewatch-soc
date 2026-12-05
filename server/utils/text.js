'use strict';

function safeText(value, max) {
  if (typeof value !== 'string') return '';
  return Array.from(value.trim()).slice(0, max).join('');
}

function validNote(value, min, max) {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  const length = Array.from(text).length;
  if (length < min || length > max) return false;
  return !/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(text);
}

module.exports = { safeText, validNote };
