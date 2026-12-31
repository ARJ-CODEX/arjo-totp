'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('appApi', {
  openExternal: (url) => ipcRenderer.invoke('app:open-external', url),
  totpStatus: () => ipcRenderer.invoke('totp:status'),
  totpCreate: (pw) => ipcRenderer.invoke('totp:create', pw),
  totpUnlock: (pw) => ipcRenderer.invoke('totp:unlock', pw),
  totpLock: () => ipcRenderer.invoke('totp:lock'),
  totpCodes: () => ipcRenderer.invoke('totp:codes'),
  totpAdd: (e) => ipcRenderer.invoke('totp:add', e),
  totpAddUri: (u) => ipcRenderer.invoke('totp:add-uri', u),
  totpDelete: (id) => ipcRenderer.invoke('totp:delete', id),
  totpRename: (p) => ipcRenderer.invoke('totp:rename', p),
  totpAdvance: (id) => ipcRenderer.invoke('totp:advance', id),
  totpCopy: (id) => ipcRenderer.invoke('totp:copy', id),
  totpExport: () => ipcRenderer.invoke('totp:export'),
  totpImport: () => ipcRenderer.invoke('totp:import'),
  totpChangePassword: (p) => ipcRenderer.invoke('totp:change-password', p),
  onLocked: (cb) => ipcRenderer.on('totp:locked', () => cb()),
});
