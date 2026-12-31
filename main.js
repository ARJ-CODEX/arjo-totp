'use strict';
const { app, BrowserWindow, ipcMain, dialog, shell, clipboard, Menu } = require('electron');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const core = require('./src/core.js');
const vault = require('./src/vault.js');
const SMOKE = process.env.ARJO_TOTP_SMOKE === '1';
const ALLOWED_EXTERNAL = new Set([
  'https://github.com/ARJ-CODEX',
  'https://arj-apps.pages.dev', 'https://arj-apps.pages.dev/',
  'https://arj-donate.pages.dev', 'https://arj-donate.pages.dev/',
]);
let win = null;
const INDEX_URL = require('url').pathToFileURL(path.join(__dirname, 'src', 'index.html')).href;
function fromMainWindow(e) { return win && !win.isDestroyed() && e.sender === win.webContents; }
function atomicWrite(file, data, mode) {
  // Follow a symlinked destination (e.g. dotfiles-managed config) instead of
  // replacing the link itself with a regular file.
  try { if (fs.lstatSync(file).isSymbolicLink()) file = fs.realpathSync(file); } catch (_) {}
  const tmp = file + '.tmp-' + crypto.randomBytes(6).toString('hex');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  try {
    fs.writeFileSync(tmp, data, mode ? { mode } : undefined);
    fs.renameSync(tmp, file);
  } catch (err) { try { fs.unlinkSync(tmp); } catch (_) {} throw err; }
  if (mode) { try { fs.chmodSync(file, mode); } catch (_) {} }
}
function safeBaseName(name) {
  const base = path.basename(String(name || 'output'));
  return base.replace(/[\\/:*?"<>|\0-\x1f]/g, '_').slice(0, 180) || 'output';
}
function createWindow() {
  win = new BrowserWindow({
    width: 1120, height: 760, minWidth: 460, minHeight: 520,
    title: 'ARJO TOTP', backgroundColor: '#14100d',
    icon: path.join(__dirname, 'assets', 'icon-256.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true,
    },
  });
  Menu.setApplicationMenu(null);
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (ALLOWED_EXTERNAL.has(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => {
    if (url !== INDEX_URL) { e.preventDefault(); if (ALLOWED_EXTERNAL.has(url)) shell.openExternal(url); }
  });
  win.webContents.session.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
  win.loadFile(path.join(__dirname, 'src', 'index.html'));
  win.on('closed', () => { win = null; });
}
function registerIpc() {
  ipcMain.handle('app:open-external', (e, url) => {
    if (!fromMainWindow(e)) return { ok: false, error: 'Rejected.' };
    if (ALLOWED_EXTERNAL.has(url)) { shell.openExternal(url); return { ok: true }; }
    return { ok: false, error: 'Link not allowed.' };
  });

  let entries = null; let vaultKey = null; let vaultSalt = null; let vaultKdf = null;
  let autoLockTimer = null; let clipboardTimer = null;
  const vaultFile = () => path.join(app.getPath('userData'), 'arjo-totp-vault.json');
  function lockVault(notify) {
    entries = null;
    if (vaultKey) vaultKey.fill(0);
    vaultKey = null; vaultSalt = null; vaultKdf = null;
    clearTimeout(autoLockTimer);
    if (notify && win && !win.isDestroyed()) win.webContents.send('totp:locked');
  }
  function touchAutoLock() {
    clearTimeout(autoLockTimer);
    autoLockTimer = setTimeout(() => lockVault(true), 5 * 60 * 1000);
  }
  function persist() {
    atomicWrite(vaultFile(),
      JSON.stringify(vault.encryptWithKey(entries, vaultKey, vaultSalt, vaultKdf), null, 2), 0o600);
  }
  function requireUnlocked(e, touch) {
    if (!fromMainWindow(e)) return { ok: false, error: 'Rejected.' };
    if (!entries) return { ok: false, locked: true, error: 'Vault is locked.' };
    if (touch !== false) touchAutoLock();
    return null;
  }
  function readVaultFile(file) {
    const st = fs.statSync(file);
    if (st.size > 5 * 1024 * 1024) throw new Error('Vault file is larger than 5 MB.');
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  }
  ipcMain.handle('totp:status', (e) => {
    if (!fromMainWindow(e)) return { exists: false, unlocked: false };
    return { exists: fs.existsSync(vaultFile()), unlocked: !!entries };
  });
  ipcMain.handle('totp:create', (e, password) => {
    if (!fromMainWindow(e)) return { ok: false, error: 'Rejected.' };
    if (fs.existsSync(vaultFile())) return { ok: false, error: 'A vault already exists.' };
    if (typeof password !== 'string' || password.length < 8 || password.length > 1024)
      return { ok: false, error: 'Use at least 8 characters.' };
    try {
      const obj = vault.encryptVault([], password);
      atomicWrite(vaultFile(), JSON.stringify(obj, null, 2), 0o600);
      const opened = vault.decryptVault(obj, password);
      entries = opened.entries; vaultKey = opened.key; vaultSalt = opened.salt; vaultKdf = opened.kdf;
      touchAutoLock();
      return { ok: true };
    } catch (err) { return { ok: false, error: err.message }; }
  });
  ipcMain.handle('totp:unlock', (e, password) => {
    if (!fromMainWindow(e)) return { ok: false, error: 'Rejected.' };
    try {
      const obj = readVaultFile(vaultFile());
      const opened = vault.decryptVault(obj, String(password || '').slice(0, 1024));
      entries = opened.entries; vaultKey = opened.key; vaultSalt = opened.salt; vaultKdf = opened.kdf;
      touchAutoLock();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err.code === 'ENOENT' ? 'No vault found.' : err.message };
    }
  });
  ipcMain.handle('totp:lock', (e) => {
    if (!fromMainWindow(e)) return { ok: false };
    lockVault(false);
    return { ok: true };
  });
  ipcMain.handle('totp:codes', (e) => {
    const bad = requireUnlocked(e, false); if (bad) return bad;
    const now = Date.now();
    return { ok: true, codes: entries.map((en) => ({
      id: en.id, issuer: en.issuer, account: en.account, type: en.type,
      algo: en.algo, digits: en.digits, period: en.period,
      code: en.type === 'hotp'
        ? vault.hotp(en.secret, en.counter, en.algo, en.digits)
        : vault.totp(en.secret, now, en.algo, en.digits, en.period),
    })) };
  });
  function addEntry(raw) {
    const entry = core.normalizeEntry({ ...raw, id: crypto.randomUUID() });
    if (entries.some((en) => en.secret === entry.secret && en.issuer === entry.issuer &&
        en.account === entry.account))
      throw new Error('That account is already in the vault.');
    if (entries.length >= 10000) throw new Error('Vault is full (10,000 entries).');
    entries.push(entry);
    try { persist(); } catch (err) { entries.pop(); throw err; }
    return entry;
  }
  ipcMain.handle('totp:add', (e, raw) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    try { addEntry(raw || {}); return { ok: true }; }
    catch (err) { return { ok: false, error: err.message }; }
  });
  ipcMain.handle('totp:add-uri', (e, uri) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    try { addEntry(core.parseOtpauth(uri)); return { ok: true }; }
    catch (err) { return { ok: false, error: err.message }; }
  });
  ipcMain.handle('totp:delete', (e, id) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    const idx = entries.findIndex((en) => en.id === id);
    if (idx < 0) return { ok: false, error: 'Entry not found.' };
    const [removed] = entries.splice(idx, 1);
    try { persist(); return { ok: true }; }
    catch (err) { entries.splice(idx, 0, removed);
      return { ok: false, error: 'Save failed: ' + err.message }; }
  });
  ipcMain.handle('totp:rename', (e, payload) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    const en = entries.find((x) => x.id === (payload || {}).id);
    if (!en) return { ok: false, error: 'Entry not found.' };
    const prev = { issuer: en.issuer, account: en.account };
    en.issuer = String(payload.issuer || '').trim().slice(0, 80) || en.issuer;
    en.account = String(payload.account || '').trim().slice(0, 80) || en.account;
    try { persist(); return { ok: true }; }
    catch (err) { en.issuer = prev.issuer; en.account = prev.account;
      return { ok: false, error: 'Save failed: ' + err.message }; }
  });
  ipcMain.handle('totp:advance', (e, id) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    const en = entries.find((x) => x.id === id);
    if (!en || en.type !== 'hotp') return { ok: false, error: 'Not a counter entry.' };
    en.counter += 1;
    try { persist(); return { ok: true }; }
    catch (err) { en.counter -= 1; return { ok: false, error: 'Save failed: ' + err.message }; }
  });
  ipcMain.handle('totp:copy', (e, id) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    const en = entries.find((x) => x.id === id);
    if (!en) return { ok: false, error: 'Entry not found.' };
    const code = en.type === 'hotp'
      ? vault.hotp(en.secret, en.counter, en.algo, en.digits)
      : vault.totp(en.secret, Date.now(), en.algo, en.digits, en.period);
    clipboard.writeText(code);
    clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(() => {
      if (clipboard.readText() === code) clipboard.clear();
    }, 30000);
    return { ok: true };
  });
  ipcMain.handle('totp:export', async (e) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    const r = await dialog.showSaveDialog(win, { defaultPath: 'arjo-totp-vault-backup.json' });
    if (r.canceled || !r.filePath) return { ok: false, canceled: true };
    try {
      atomicWrite(r.filePath, fs.readFileSync(vaultFile()), 0o600);
      return { ok: true, path: r.filePath };
    } catch (err) { return { ok: false, error: 'Export failed: ' + err.message }; }
  });
  ipcMain.handle('totp:import', async (e) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    const r = await dialog.showOpenDialog(win, {
      properties: ['openFile'],
      filters: [{ name: 'ARJO TOTP vault', extensions: ['json'] }],
    });
    if (r.canceled || !r.filePaths.length) return { ok: false, canceled: true };
    try {
      const obj = readVaultFile(r.filePaths[0]);
      if (!vault.isVault(obj)) return { ok: false, error: 'That file is not an ARJO TOTP vault backup.' };
      if (fs.existsSync(vaultFile())) {
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        fs.copyFileSync(vaultFile(), vaultFile() + '.pre-import-' + stamp);
        try { fs.chmodSync(vaultFile() + '.pre-import-' + stamp, 0o600); } catch (_) {}
      }
      atomicWrite(vaultFile(), JSON.stringify(obj, null, 2), 0o600);
      lockVault(false);
      return { ok: true };
    } catch (err) { return { ok: false, error: 'Import failed: ' + err.message }; }
  });
  ipcMain.handle('totp:change-password', (e, payload) => {
    const bad = requireUnlocked(e); if (bad) return bad;
    const p = payload || {};
    if (typeof p.next !== 'string' || p.next.length < 8 || p.next.length > 1024)
      return { ok: false, error: 'New password needs at least 8 characters.' };
    try {
      const obj = readVaultFile(vaultFile());
      const verify = vault.decryptVault(obj, String(p.current || '').slice(0, 1024));
      verify.key.fill(0); // verified current password; wipe derived key
      const fresh = vault.encryptVault(entries, p.next);
      atomicWrite(vaultFile(), JSON.stringify(fresh, null, 2), 0o600);
      const opened = vault.decryptVault(fresh, p.next);
      if (vaultKey) vaultKey.fill(0);
      vaultKey = opened.key; vaultSalt = opened.salt; vaultKdf = opened.kdf;
      return { ok: true };
    } catch (err) { return { ok: false, error: err.message }; }
  });

}
async function runSmoke() {
  const out = { ok: false, checks: [] };
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('load timeout')), 20000);
      win.webContents.once('did-finish-load', () => { clearTimeout(t); resolve(); });
    });
    await new Promise((r) => setTimeout(r, 700));
    out.app = await win.webContents.executeJavaScript(`(async () => {
   const wait = (ms) => new Promise((r) => setTimeout(r, ms));
   for (let i = 0; i < 100 && document.querySelector('#confirmWrap').hidden; i++) await wait(100);
   document.querySelector('#vaultPassword').value = 'smoke-test-password';
   document.querySelector('#vaultPassword2').value = 'smoke-test-password';
   document.querySelector('#unlockBtn').click();
   for (let i = 0; i < 100 && document.querySelector('#codesPanel').hidden; i++) await wait(100);
   const created = !document.querySelector('#codesPanel').hidden;
   const add = await window.appApi.totpAdd({ issuer: 'Smoke', account: 'a@b.c',
     secret: 'JBSWY3DPEHPK3PXP', type: 'totp', algo: 'SHA1', digits: 6, period: 30 });
   document.querySelector('#search').dispatchEvent(new Event('input'));
   await wait(600);
   await window.appApi.totpLock();
   const wrong = await window.appApi.totpUnlock('wrong-password');
   const right = await window.appApi.totpUnlock('smoke-test-password');
   const codes = await window.appApi.totpCodes();
   const code = codes.ok && codes.codes.length ? codes.codes[0].code : '';
   return { ok: created && add.ok && !wrong.ok && right.ok && /^[0-9]{6}$/.test(code),
            created, addOk: add.ok, wrongRejected: !wrong.ok, codeDigits: code.length,
            lockError: document.querySelector('#lockError').textContent,
            status: await window.appApi.totpStatus() };
 })()`);
    const drawer = await win.webContents.executeJavaScript(`(() => {
      document.querySelector('#menuBtn').click();
      const d = document.querySelector('#drawer');
      const r = d.querySelector('.arj-menu-foot').getBoundingClientRect();
      return { open: d.classList.contains('is-open'),
               footInView: r.bottom <= window.innerHeight + 1 && r.top >= 0,
               menuLinks: d.querySelectorAll('.arj-links a').length };
    })()`);
    await new Promise((r) => setTimeout(r, 350));
    out.drawer = drawer;
    await win.webContents.executeJavaScript(`document.querySelector('#drawerClose').click()`);
    if (process.env.ARJO_TOTP_SHOT) {
      const image = await win.webContents.capturePage();
      fs.writeFileSync(process.env.ARJO_TOTP_SHOT, image.toPNG());
    }
    for (const [w, h] of [[1120, 760], [820, 620], [520, 700], [480, 560]]) {
      win.setSize(w, h);
      await new Promise((r) => setTimeout(r, 320));
      const report = await win.webContents.executeJavaScript(`(() => {
        const de = document.documentElement;
        const footer = document.querySelector('.arj-footer');
        const main = document.querySelector('main');
        const fr = footer.getBoundingClientRect(); const mr = main.getBoundingClientRect();
        let worst = 0;
        document.querySelectorAll('.card,.panel,.toolbar,.banner').forEach((el) => {
          worst = Math.max(worst, el.scrollWidth - el.clientWidth);
        });
        return { innerW: window.innerWidth, scrollW: de.scrollWidth, clientW: de.clientWidth,
          hOverflow: de.scrollWidth > de.clientWidth + 1, cardOverflow: worst,
          footerOverlapsMain: fr.top < mr.bottom - 1,
          links: document.querySelectorAll('.arj-links a').length,
          copyText: (document.querySelector('.arj-footer .arj-copy') || {}).textContent || '',
          hasGuide: !!document.querySelector('#view-guide'),
          bridge: typeof window.appApi, core: typeof window.TotpCore };
      })()`);
      out.checks.push({ size: w + 'x' + h, ...report });
    }
    out.ok = drawer.open && drawer.footInView && drawer.menuLinks === 3 &&
      (!out.app || out.app.ok !== false) &&
      out.checks.every((c) => !c.hOverflow && c.cardOverflow <= 1 && !c.footerOverlapsMain &&
        c.links === 6 && c.copyText.trim() === '© A.R.J' && c.hasGuide &&
        c.bridge === 'object' && c.core === 'object');
  } catch (err) { out.error = err.message; }
  console.log('ARJO_TOTP_SMOKE ' + JSON.stringify(out));
  app.exit(out.ok ? 0 : 1);
}
const gotLock = app.requestSingleInstanceLock();
if (!gotLock && !SMOKE) { app.quit(); } else {
  app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
  app.whenReady().then(() => {
    if (SMOKE) {
      const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'arjo-totp-smoke-'));
      app.setPath('userData', dir);
    }
    
    registerIpc();
    createWindow();
    if (SMOKE) runSmoke();
    app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
  });
  app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
  
}
