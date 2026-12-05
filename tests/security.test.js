'use strict';

const test=require('node:test');
const assert=require('node:assert/strict');
const {hashPassword,verifyPassword}=require('../server/utils/security');

test('admin password hashes verify and do not reveal the password',()=>{
  const password='BlueWatch example password!';
  const saved=hashPassword(password);
  assert.match(saved,/^scrypt\$16384\$8\$1\$/);
  assert.equal(saved.includes(password),false);
  assert.equal(verifyPassword(password,saved),true);
  assert.equal(verifyPassword('wrong password',saved),false);
});

test('each password hash uses a fresh salt',()=>{
  assert.notEqual(hashPassword('BlueWatch example password!'),hashPassword('BlueWatch example password!'));
});
