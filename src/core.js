'use strict';
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.TotpCore = api;
})(typeof self !== 'undefined' ? self : this, function () {
  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  function normalizeSecret(secret) {
    return String(secret || '').toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  }
  function base32Decode(secret) {
    const s = normalizeSecret(secret);
    if (s.length > 512) throw new Error('Secret is too long.');
    if (!s || /[^A-Z2-7]/.test(s)) throw new Error('Secret is not valid Base32.');
    let bits = 0, value = 0;
    const out = [];
    for (const ch of s) {
      value = (value << 5) | B32.indexOf(ch);
      bits += 5;
      if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
    }
    if (out.length < 10) throw new Error('Secret is too short (need at least 10 bytes).');
    return out;
  }
  function base32Encode(bytes) {
    let bits = 0, value = 0, out = '';
    for (const b of bytes) {
      value = (value << 8) | b; bits += 8;
      while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32[(value << (5 - bits)) & 31];
    return out;
  }
  function parseOtpauth(uri) {
    let u;
    try { u = new URL(String(uri || '').trim()); } catch (_) {
      throw new Error('Not a valid otpauth:// URI.');
    }
    if (u.protocol !== 'otpauth:') throw new Error('URI must start with otpauth://');
    const type = u.hostname.toLowerCase();
    if (type !== 'totp' && type !== 'hotp') throw new Error('Only totp and hotp are supported.');
    let label;
    try { label = decodeURIComponent(u.pathname.replace(/^\//, '')); }
    catch (_) { throw new Error('URI label is not valid percent-encoding.'); }
    const q = u.searchParams;
    const secret = normalizeSecret(q.get('secret') || '');
    base32Decode(secret);
    let issuer = q.get('issuer') || '';
    let account = label;
    if (label.includes(':')) {
      const parts = label.split(':');
      if (!issuer) issuer = parts[0].trim();
      account = parts.slice(1).join(':').trim();
    }
    const algo = (q.get('algorithm') || 'SHA1').toUpperCase();
    if (!['SHA1', 'SHA256', 'SHA512'].includes(algo)) throw new Error('Unsupported algorithm: ' + algo);
    const digits = Number(q.get('digits') || 6);
    if (![6, 7, 8].includes(digits)) throw new Error('Digits must be 6, 7 or 8.');
    const period = Number(q.get('period') || 30);
    if (type === 'totp' && (!Number.isInteger(period) || period < 10 || period > 300))
      throw new Error('Period must be between 10 and 300 seconds.');
    const counter = Number(q.get('counter') || 0);
    if (type === 'hotp' && (!Number.isSafeInteger(counter) || counter < 0))
      throw new Error('HOTP counter must be a non-negative integer.');
    return { type, issuer: issuer.slice(0, 80), account: (account || 'account').slice(0, 80),
             secret, algo, digits, period: type === 'totp' ? period : 30, counter };
  }
  function normalizeEntry(e) {
    e = e || {};
    const secret = normalizeSecret(e.secret);
    base32Decode(secret);
    const type = e.type === 'hotp' ? 'hotp' : 'totp';
    const algo = ['SHA1', 'SHA256', 'SHA512'].includes(String(e.algo || 'SHA1').toUpperCase())
      ? String(e.algo || 'SHA1').toUpperCase() : 'SHA1';
    const digits = [6, 7, 8].includes(Number(e.digits)) ? Number(e.digits) : 6;
    let period = Math.round(Number(e.period) || 30);
    period = Math.min(300, Math.max(10, period));
    return {
      id: String(e.id || ''),
      type, algo, digits, period, secret,
      issuer: String(e.issuer || '').trim().slice(0, 80) || 'Unknown',
      account: String(e.account || '').trim().slice(0, 80) || 'account',
      counter: Math.min(Number.MAX_SAFE_INTEGER, Math.max(0, Math.round(Number(e.counter) || 0))),
    };
  }
  function periodRemaining(nowMs, period) {
    const p = Math.max(1, Number(period) || 30);
    const elapsed = (Number(nowMs) / 1000) % p;
    return Math.ceil(p - elapsed);
  }
  function groupCode(code) {
    const c = String(code || '');
    return c.length === 6 ? c.slice(0, 3) + ' ' + c.slice(3) : c;
  }
  function passwordStrength(pw) {
    const s = String(pw || '');
    let score = 0;
    if (s.length >= 8) score++;
    if (s.length >= 12) score++;
    if (/[a-z]/.test(s) && /[A-Z]/.test(s)) score++;
    if (/\d/.test(s)) score++;
    if (/[^A-Za-z0-9]/.test(s)) score++;
    return { score, label: ['very weak', 'weak', 'fair', 'good', 'strong', 'excellent'][score] };
  }
  return { normalizeSecret, base32Decode, base32Encode, parseOtpauth, normalizeEntry,
           periodRemaining, groupCode, passwordStrength };
});
