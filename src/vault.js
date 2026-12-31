'use strict';
const crypto = require('crypto');
const core = require('./core.js');
// New vaults use N=65536; decrypt honours the (bounded) parameters stored
// in the file so older N=32768 vaults keep working.
const SCRYPT = { N: 65536, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
function validKdf(kdf) {
  return !!kdf && kdf.name === 'scrypt' &&
    Number.isInteger(kdf.N) && kdf.N >= 16384 && kdf.N <= 262144 &&
    (kdf.N & (kdf.N - 1)) === 0 &&
    Number.isInteger(kdf.r) && kdf.r >= 1 && kdf.r <= 16 &&
    Number.isInteger(kdf.p) && kdf.p >= 1 && kdf.p <= 4 &&
    typeof kdf.salt === 'string';
}
function b64len(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return -1;
  return Buffer.from(s, 'base64').length;
}
function deriveKey(password, salt, params) {
  const k = params || SCRYPT;
  return crypto.scryptSync(String(password), salt, 32,
    { N: k.N, r: k.r, p: k.p, maxmem: 256 * 1024 * 1024 });
}
function encryptVault(entries, password) {
  const salt = crypto.randomBytes(16);
  const key = deriveKey(password, salt);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plain = Buffer.from(JSON.stringify({ entries }), 'utf8');
  const data = Buffer.concat([cipher.update(plain), cipher.final()]);
  return {
    format: 'arjo-totp-vault', version: 1,
    kdf: { name: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: salt.toString('base64') },
    cipher: { name: 'aes-256-gcm', iv: iv.toString('base64'),
              tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') },
  };
}
function isVault(obj) {
  // Structural validation: import must never replace a good vault with a
  // file that cannot possibly decrypt.
  return !!obj && obj.format === 'arjo-totp-vault' && obj.version === 1 &&
    validKdf(obj.kdf) && b64len(obj.kdf.salt) >= 16 && b64len(obj.kdf.salt) <= 64 &&
    !!obj.cipher && obj.cipher.name === 'aes-256-gcm' &&
    b64len(obj.cipher.iv) === 12 && b64len(obj.cipher.tag) === 16 &&
    b64len(obj.cipher.data) > 0;
}
function decryptVault(obj, password) {
  if (!isVault(obj)) throw new Error('Not an ARJO TOTP vault file.');
  const salt = Buffer.from(obj.kdf.salt, 'base64');
  const key = deriveKey(password, salt, obj.kdf);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key,
    Buffer.from(obj.cipher.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(obj.cipher.tag, 'base64'));
  let plain;
  try {
    plain = Buffer.concat([decipher.update(Buffer.from(obj.cipher.data, 'base64')),
                           decipher.final()]);
  } catch (_) {
    throw new Error('Wrong password or corrupted vault.');
  }
  const parsed = JSON.parse(plain.toString('utf8'));
  if (!parsed || !Array.isArray(parsed.entries) || parsed.entries.length > 10000)
    throw new Error('Vault contents are corrupted.');
  const entries = parsed.entries.map((e) => core.normalizeEntry(e));
  return { entries, key, salt, kdf: { N: obj.kdf.N, r: obj.kdf.r, p: obj.kdf.p } };
}
function encryptWithKey(entries, key, salt, kdfParams) {
  const k = kdfParams || SCRYPT;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify({ entries }), 'utf8')), cipher.final()]);
  return {
    format: 'arjo-totp-vault', version: 1,
    kdf: { name: 'scrypt', N: k.N, r: k.r, p: k.p, salt: salt.toString('base64') },
    cipher: { name: 'aes-256-gcm', iv: iv.toString('base64'),
              tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') },
  };
}
function hotp(secretBase32, counter, algo, digits) {
  const key = Buffer.from(core.base32Decode(secretBase32));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.min(Number.MAX_SAFE_INTEGER, Math.max(0, Math.floor(Number(counter) || 0)))));
  const hash = crypto.createHmac(String(algo || 'SHA1').toLowerCase(), key).update(msg).digest();
  const offset = hash[hash.length - 1] & 0x0f;
  const binary = ((hash[offset] & 0x7f) << 24) | (hash[offset + 1] << 16) |
                 (hash[offset + 2] << 8) | hash[offset + 3];
  return String(binary % (10 ** digits)).padStart(digits, '0');
}
function totp(secretBase32, nowMs, algo, digits, period) {
  const counter = Math.floor(nowMs / 1000 / (period || 30));
  return hotp(secretBase32, counter, algo, digits);
}
module.exports = { encryptVault, decryptVault, encryptWithKey, isVault, hotp, totp };
