'use strict';
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'); const path = require('path');
const core = require('../src/core.js'); const vault = require('../src/vault.js');
const root = path.join(__dirname, '..'); const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const SECRET = 'JBSWY3DPEHPK3PXP';
test('garbage vault structure rejected (import cannot clobber)', () => {
  assert.ok(!vault.isVault({ format: 'arjo-totp-vault', version: 1, kdf: {}, cipher: { data: 'x' } }));
  assert.ok(!vault.isVault({ format: 'arjo-totp-vault', version: 1,
    kdf: { name: 'scrypt', N: 1000, r: 8, p: 1, salt: Buffer.alloc(16).toString('base64') },
    cipher: { name: 'aes-256-gcm', iv: Buffer.alloc(12).toString('base64'),
              tag: Buffer.alloc(16).toString('base64'), data: Buffer.alloc(32).toString('base64') } }));
});
test('new vault N=65536; stored kdf params honoured on decrypt+persist', () => {
  const entries = [core.normalizeEntry({ id: '1', issuer: 'X', account: 'a', secret: SECRET })];
  const obj = vault.encryptVault(entries, 'correct horse battery');
  assert.strictEqual(obj.kdf.N, 65536);
  const opened = vault.decryptVault(obj, 'correct horse battery');
  const again = vault.encryptWithKey(opened.entries, opened.key, opened.salt, opened.kdf);
  assert.strictEqual(again.kdf.N, 65536);
  assert.strictEqual(vault.decryptVault(again, 'correct horse battery').entries.length, 1);
});
test('empty vault (new user) round-trips', () => {
  const obj = vault.encryptVault([], 'correct horse battery');
  assert.ok(vault.isVault(obj));
  assert.strictEqual(vault.decryptVault(obj, 'correct horse battery').entries.length, 0);
});
test('counter/secret caps; hotp never throws on huge counter', () => {
  assert.strictEqual(core.normalizeEntry({ secret: SECRET, counter: 1e21 }).counter,
    Number.MAX_SAFE_INTEGER);
  assert.match(vault.hotp(SECRET, 1e21, 'SHA1', 6), /^\d{6}$/);
  assert.throws(() => core.normalizeEntry({ secret: 'A'.repeat(600) }), /too long/);
  assert.throws(() => core.parseOtpauth(
    'otpauth://hotp/X?secret=' + SECRET + '&counter=99999999999999999999'));
});
test('auto-lock: codes poll does not touch timer; no generic file IPC', () => {
  const main = read('main.js');
  assert.match(main, /totp:codes'[\s\S]{0,120}requireUnlocked\(e, false\)/);
  assert.ok(!/app:save-text|app:open-text|app:copy/.test(main));
  assert.match(main, /pre-import-/);
  assert.strictEqual(JSON.parse(read('package.json')).build.afterPack, 'scripts/after-pack.js');
  assert.ok(!/Pro license/.test(read('LICENSE')));
  assert.match(main, /url !== INDEX_URL/);
});
