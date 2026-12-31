'use strict';
const $ = (s, r) => (r || document).querySelector(s);
const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
let toastTimer = null;
function toast(msg) {
  let t = $('#toast');
  if (!t) { t = document.createElement('div'); t.id = 'toast'; t.className = 'toast'; t.setAttribute('role', 'status'); document.body.appendChild(t); }
  t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 3600);
}
function confirmDialog(title, message, confirmLabel) {
  return new Promise((resolve) => {
    const back = document.createElement('div'); back.className = 'modal-back';
    back.innerHTML = '<div class="modal" role="dialog" aria-modal="true"><h3></h3><p></p>' +
      '<div class="row"><button class="btn btn-ghost" data-a="cancel">Cancel</button>' +
      '<button class="btn" data-a="ok"></button></div></div>';
    back.querySelector('h3').textContent = title;
    back.querySelector('p').textContent = message;
    back.querySelector('[data-a="ok"]').textContent = confirmLabel || 'Confirm';
    const done = (v) => { back.remove(); document.removeEventListener('keydown', onKey); resolve(v); };
    const onKey = (e) => { if (e.key === 'Escape') done(false); };
    document.addEventListener('keydown', onKey);
    back.addEventListener('click', (e) => {
      if (e.target === back) done(false);
      const a = e.target.getAttribute && e.target.getAttribute('data-a');
      if (a === 'ok') done(true); if (a === 'cancel') done(false);
    });
    document.body.appendChild(back);
    back.querySelector('[data-a="cancel"]').focus();
  });
}

function promptDialog(title, label, initial) {
  return new Promise((resolve) => {
    const back = document.createElement('div'); back.className = 'modal-back';
    back.innerHTML = '<div class="modal" role="dialog" aria-modal="true"><h3></h3>' +
      '<label><span></span><input></label>' +
      '<div class="row"><button class="btn btn-ghost" data-a="cancel">Cancel</button>' +
      '<button class="btn" data-a="ok">OK</button></div></div>';
    back.querySelector('h3').textContent = title;
    back.querySelector('label span').textContent = label;
    const input = back.querySelector('input');
    input.value = initial || '';
    const done = (v) => { back.remove(); document.removeEventListener('keydown', onKey); resolve(v); };
    const onKey = (e) => { if (e.key === 'Escape') done(null); if (e.key === 'Enter') done(input.value); };
    document.addEventListener('keydown', onKey);
    back.addEventListener('click', (e) => {
      if (e.target === back) done(null);
      const a = e.target.getAttribute && e.target.getAttribute('data-a');
      if (a === 'ok') done(input.value); if (a === 'cancel') done(null);
    });
    document.body.appendChild(back);
    input.focus(); input.select();
  });
}
function showView(name) {
  $$('.view').forEach((v) => v.classList.toggle('is-active', v.id === 'view-' + name));
  $$('.nav-item').forEach((n) => n.classList.toggle('is-active', n.dataset.view === name));
  closeDrawer();
  $('#main').scrollTop = 0;
}
function closeDrawer() {
  $('#drawer').classList.remove('is-open'); $('#backdrop').hidden = true;
  $('#menuBtn').setAttribute('aria-expanded', 'false');
}
document.addEventListener('DOMContentLoaded', () => {
  $('#menuBtn').addEventListener('click', () => {
    const open = $('#drawer').classList.toggle('is-open');
    $('#backdrop').hidden = !open;
    $('#menuBtn').setAttribute('aria-expanded', String(open));
  });
  $('#drawerClose').addEventListener('click', closeDrawer);
  $('#backdrop').addEventListener('click', closeDrawer);
  $$('.nav-item').forEach((n) => n.addEventListener('click', () => showView(n.dataset.view)));
  $$('.arj-links a').forEach((a) => a.addEventListener('click', (e) => {
    e.preventDefault(); window.appApi.openExternal(a.href);
  }));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
  if (typeof initApp === 'function') initApp();
});


const Core = window.TotpCore;
let unlocked = false;
let codes = [];
let refreshTimer = null;
function showLocked(exists) {
  unlocked = false; codes = [];
  clearInterval(refreshTimer);
  $('#lockPanel').hidden = false;
  $('#codesPanel').hidden = true;
  $('#lockTitle').textContent = exists ? 'Unlock vault' : 'Create your vault';
  $('#unlockBtn').textContent = exists ? 'Unlock' : 'Create vault';
  $('#confirmWrap').hidden = exists;
  $('#lockText').textContent = exists
    ? 'Enter your vault password to see your codes.'
    : 'Choose a strong vault password. Secrets are encrypted with AES-256-GCM ' +
      '(key derived with scrypt) and never leave this device.';
  $('#vaultPassword').value = ''; $('#vaultPassword2').value = '';
  $('#lockError').textContent = '';
}
function showCodes() {
  unlocked = true;
  $('#lockPanel').hidden = true;
  $('#codesPanel').hidden = false;
  refreshCodes();
  clearInterval(refreshTimer);
  refreshTimer = setInterval(tick, 500);
}
let lastRemaining = null;
async function tick() {
  if (!unlocked) return;
  const totpPeriods = codes.filter((c) => c.type === 'totp').map((c) => c.period);
  const period = totpPeriods.length ? Math.min(...totpPeriods) : 30;
  const remaining = Core.periodRemaining(Date.now(), period);
  $$('#codeList .bar-fill').forEach((f) => {
    const p = Number(f.dataset.period) || 30;
    f.style.width = Math.round(Core.periodRemaining(Date.now(), p) / p * 100) + '%';
  });
  if (lastRemaining !== null && remaining > lastRemaining) refreshCodes();
  lastRemaining = remaining;
}
async function refreshCodes() {
  const r = await window.appApi.totpCodes();
  if (!r.ok) { if (r.locked) showLocked(true); return; }
  codes = r.codes;
  renderCodes();
}
function renderCodes() {
  const q = $('#search').value.trim().toLowerCase();
  const shown = codes.filter((c) =>
    !q || (c.issuer + ' ' + c.account).toLowerCase().includes(q));
  $('#codeList').innerHTML = shown.length ? shown.map((c) =>
    '<div class="card"><div class="row"><span class="grow"><strong>' + esc(c.issuer) +
    '</strong> <span class="muted">' + esc(c.account) + '</span><br>' +
    '<button class="btn btn-ghost big-code" data-copy="' + esc(c.id) +
    '" title="Copy code">' + esc(Core.groupCode(c.code)) + '</button> ' +
    '<span class="badge">' + c.type.toUpperCase() + ' · ' + c.algo + ' · ' + c.digits + ' digits</span>' +
    (c.type === 'hotp' ? ' <button class="btn btn-ghost" data-advance="' + esc(c.id) + '">Next code</button>' : '') +
    '</span><button class="btn btn-ghost" data-rename="' + esc(c.id) + '">Rename</button>' +
    '<button class="btn btn-danger" data-delete="' + esc(c.id) + '">Delete</button></div>' +
    (c.type === 'totp'
      ? '<div class="bar mt8"><div class="bar-fill" data-period="' + c.period + '"></div></div>'
      : '') + '</div>'
  ).join('') : '<div class="card"><p class="muted">' +
    (codes.length ? 'No entries match your search.' : 'No accounts yet — add one below.') + '</p></div>';
  $$('#codeList [data-copy]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.appApi.totpCopy(b.dataset.copy);
    toast(r.ok ? 'Code copied — clipboard clears in 30 seconds.' : (r.error || 'Copy failed.'));
  }));
  $$('#codeList [data-advance]').forEach((b) => b.addEventListener('click', async () => {
    const r = await window.appApi.totpAdvance(b.dataset.advance);
    if (!r.ok) toast(r.error || 'Failed.'); else refreshCodes();
  }));
  $$('#codeList [data-delete]').forEach((b) => b.addEventListener('click', async () => {
    const entry = codes.find((c) => c.id === b.dataset.delete);
    if (!await confirmDialog('Delete account?',
      'Delete ' + (entry ? entry.issuer + ' (' + entry.account + ')' : 'this entry') +
      '? You will need the original secret to add it again.', 'Delete')) return;
    const r = await window.appApi.totpDelete(b.dataset.delete);
    if (!r.ok) toast(r.error || 'Delete failed.'); else { toast('Deleted.'); refreshCodes(); }
  }));
  $$('#codeList [data-rename]').forEach((b) => b.addEventListener('click', async () => {
    const entry = codes.find((c) => c.id === b.dataset.rename);
    if (!entry) return;
    const issuer = await promptDialog('Rename account', 'Issuer', entry.issuer);
    if (issuer == null) return;
    const account = await promptDialog('Rename account', 'Account', entry.account);
    if (account == null) return;
    const r = await window.appApi.totpRename({ id: entry.id, issuer, account });
    if (!r.ok) toast(r.error || 'Rename failed.'); else refreshCodes();
  }));
  tick();
}
async function initApp() {
  const status = await window.appApi.totpStatus();
  if (status.unlocked) showCodes(); else showLocked(status.exists);
  window.appApi.onLocked(() => { showLocked(true); toast('Vault auto-locked.'); });
  $('#vaultPassword').addEventListener('input', () => {
    const s = Core.passwordStrength($('#vaultPassword').value);
    $('#strengthLine').textContent = $('#confirmWrap').hidden ? '' :
      'Password strength: ' + s.label;
  });
  $('#vaultPassword').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#unlockBtn').click(); });
  $('#unlockBtn').addEventListener('click', async () => {
    const pw = $('#vaultPassword').value;
    const creating = !$('#confirmWrap').hidden;
    if (creating) {
      if (pw.length < 8) { $('#lockError').textContent = 'Use at least 8 characters.'; return; }
      if (pw !== $('#vaultPassword2').value) { $('#lockError').textContent = 'Passwords do not match.'; return; }
    }
    $('#unlockBtn').disabled = true;
    const r = creating ? await window.appApi.totpCreate(pw) : await window.appApi.totpUnlock(pw);
    $('#unlockBtn').disabled = false;
    if (!r.ok) { $('#lockError').textContent = r.error || 'Failed.'; return; }
    showCodes();
    toast(creating ? 'Vault created.' : 'Vault unlocked.');
  });
  $('#lockBtn').addEventListener('click', async () => {
    await window.appApi.totpLock(); showLocked(true);
  });
  $('#search').addEventListener('input', renderCodes);
  $('#addUriBtn').addEventListener('click', async () => {
    const r = await window.appApi.totpAddUri($('#otpUri').value);
    if (!r.ok) { toast(r.error || 'Could not add.'); return; }
    $('#otpUri').value = ''; toast('Account added.'); refreshCodes();
  });
  $('#addManualBtn').addEventListener('click', async () => {
    const r = await window.appApi.totpAdd({
      issuer: $('#newIssuer').value, account: $('#newAccount').value,
      secret: $('#newSecret').value, type: $('#newType').value,
      algo: $('#newAlgo').value, digits: Number($('#newDigits').value),
      period: Number($('#newPeriod').value),
    });
    if (!r.ok) { toast(r.error || 'Could not add.'); return; }
    $('#newSecret').value = ''; toast('Account added.'); refreshCodes();
  });
  $('#exportBtn').addEventListener('click', async () => {
    const r = await window.appApi.totpExport();
    if (r.canceled) toast('Export canceled.');
    else if (!r.ok) toast(r.error);
    else toast('Encrypted backup saved to ' + r.path);
  });
  $('#importBtn').addEventListener('click', async () => {
    if (!await confirmDialog('Import backup?',
      'This replaces the current vault with the backup file. The vault will lock and ' +
      'you will unlock it with the backup password.', 'Import')) return;
    const r = await window.appApi.totpImport();
    if (r.canceled) toast('Import canceled.');
    else if (!r.ok) toast(r.error);
    else { showLocked(true); toast('Backup imported. Unlock with its password.'); }
  });
  $('#changePwBtn').addEventListener('click', async () => {
    const r = await window.appApi.totpChangePassword({
      current: $('#curPassword').value, next: $('#newPassword').value });
    if (!r.ok) { toast(r.error || 'Failed.'); return; }
    $('#curPassword').value = ''; $('#newPassword').value = '';
    toast('Vault password changed.');
  });
}
