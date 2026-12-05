'use strict';

const crypto = require('node:crypto');

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const options = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
  const derived = crypto.scryptSync(password, salt, 64, options);
  return `scrypt$${options.N}$${options.r}$${options.p}$${salt.toString('hex')}$${derived.toString('hex')}`;
}

function verifyPassword(password, savedHash) {
  try {
    const [scheme,n,r,p,saltHex,expectedHex] = String(savedHash).split('$');
    if (scheme !== 'scrypt' || !n || !r || !p || !saltHex || !expectedHex) return false;
    const expected = Buffer.from(expectedHex,'hex');
    const actual = crypto.scryptSync(password,Buffer.from(saltHex,'hex'),expected.length,{ N:Number(n),r:Number(r),p:Number(p),maxmem:64*1024*1024 });
    return actual.length === expected.length && crypto.timingSafeEqual(actual,expected);
  } catch { return false; }
}

function readInput(label, masked) {
  return new Promise((resolve,reject) => {
    const input = process.stdin;
    if (!input.isTTY || typeof input.setRawMode !== 'function') return reject(new Error('Run this setup command in PowerShell or Command Prompt.'));
    process.stdout.write(label);
    require('node:readline').emitKeypressEvents(input);
    input.setRawMode(true); input.resume();
    let value = '';
    const finish = (error) => { input.removeListener('keypress',onKey); input.setRawMode(false); process.stdout.write('\n'); error ? reject(error) : resolve(value); };
    const onKey = (character,key={}) => {
      if (key.ctrl && key.name === 'c') return finish(new Error('Setup cancelled.'));
      if (key.name === 'return' || key.name === 'enter') return finish();
      if (key.name === 'backspace') { if (value.length) { value=value.slice(0,-1); process.stdout.write('\b \b'); } return; }
      if (character && !key.ctrl && !key.meta && character >= ' ') { value += character; process.stdout.write(masked ? '*' : character); }
    };
    input.on('keypress',onKey);
  });
}

module.exports = { hashPassword, verifyPassword, readInput };
