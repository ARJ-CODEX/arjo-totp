'use strict';
const test = require('node:test');
const assert = require('node:assert');
const core = require('../src/core.js');
const vault = require('../src/vault.js');
test('base32 round trip and validation', () => {
  const bytes = Buffer.from('12345678901234567890');
  const enc = core.base32Encode(bytes);
  assert.strictEqual(enc, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.deepStrictEqual(Buffer.from(core.base32Decode(enc)), bytes);
  assert.deepStrictEqual(Buffer.from(core.base32Decode('jbsw y3dp-ehpk3pxp')),
    Buffer.from('Hello!\xde\xad\xbe\xef', 'binary'));
  assert.throws(() => core.base32Decode('not!base32'));
  assert.throws(() => core.base32Decode('JBSWY3DP')); // too short
});
test('RFC 4226 HOTP vectors', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const expected = ['755224', '287082', '359152', '969429', '338314',
                    '254676', '287922', '162583', '399871', '520489'];
  expected.forEach((code, counter) =>
    assert.strictEqual(vault.hotp(secret, counter, 'SHA1', 6), code));
});
test('RFC 6238 TOTP vectors (SHA1/256/512, 8 digits)', () => {
  const s1 = core.base32Encode(Buffer.from('12345678901234567890'));
  const s256 = core.base32Encode(Buffer.from('12345678901234567890123456789012'));
  const s512 = core.base32Encode(Buffer.from(
    '1234567890123456789012345678901234567890123456789012345678901234'));
  assert.strictEqual(vault.totp(s1, 59000, 'SHA1', 8, 30), '94287082');
  assert.strictEqual(vault.totp(s256, 59000, 'SHA256', 8, 30), '46119246');
  assert.strictEqual(vault.totp(s512, 59000, 'SHA512', 8, 30), '90693936');
  assert.strictEqual(vault.totp(s1, 1111111109000, 'SHA1', 8, 30), '07081804');
});
test('otpauth URI parsing and rejection', () => {
  const e = core.parseOtpauth(
    'otpauth://totp/GitHub:you%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=7&period=60');
  assert.deepStrictEqual(
    { issuer: e.issuer, account: e.account, digits: e.digits, period: e.period },
    { issuer: 'GitHub', account: 'you@example.com', digits: 7, period: 60 });
  assert.throws(() => core.parseOtpauth('https://example.com'));
  assert.throws(() => core.parseOtpauth('otpauth://totp/X?secret=bad!'));
  assert.throws(() => core.parseOtpauth('otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&algorithm=MD5'));
  const h = core.parseOtpauth('otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP&counter=5');
  assert.strictEqual(h.counter, 5);
});
test('vault encrypt/decrypt, wrong password, tamper detection', () => {
  const entries = [core.normalizeEntry({ id: '1', issuer: 'GitHub', account: 'a@b.c',
    secret: 'JBSWY3DPEHPK3PXP' })];
  const obj = vault.encryptVault(entries, 'correct horse battery');
  assert.ok(vault.isVault(obj));
  assert.ok(!JSON.stringify(obj).includes('JBSWY3DPEHPK3PXP'));
  const opened = vault.decryptVault(obj, 'correct horse battery');
  assert.strictEqual(opened.entries[0].issuer, 'GitHub');
  assert.throws(() => vault.decryptVault(obj, 'wrong password'), /Wrong password/);
  const tampered = JSON.parse(JSON.stringify(obj));
  const data = Buffer.from(tampered.cipher.data, 'base64');
  data[0] ^= 1;
  tampered.cipher.data = data.toString('base64');
  assert.throws(() => vault.decryptVault(tampered, 'correct horse battery'));
  assert.ok(!vault.isVault({ format: 'other' }));
});
test('normalizeEntry clamps and period remaining', () => {
  const e = core.normalizeEntry({ secret: 'jbswy3dpehpk3pxp', digits: 9, period: 9999, algo: 'md5' });
  assert.strictEqual(e.digits, 6); assert.strictEqual(e.period, 300); assert.strictEqual(e.algo, 'SHA1');
  assert.strictEqual(core.periodRemaining(0, 30), 30);
  assert.strictEqual(core.periodRemaining(29500, 30), 1);
  assert.strictEqual(core.groupCode('123456'), '123 456');
  assert.ok(core.passwordStrength('Abcdef1!long').score >= 4);
});
