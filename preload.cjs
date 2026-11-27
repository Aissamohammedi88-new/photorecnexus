'use strict';
const { contextBridge, ipcRenderer } = require('electron');

const invoke = (channel) => (...args) => ipcRenderer.invoke(channel, ...args);
const subscribe = (channel) => (cb) => {
  const listener = (_e, payload) => cb(payload);
  ipcRenderer.on(channel, listener);
  return () => ipcRenderer.removeListener(channel, listener);
};

contextBridge.exposeInMainWorld('phenix', {
  systemInfo: invoke('system:info'),
  listDisks: invoke('disks:list'),
  smart: invoke('smart:query'),
  validateTarget: invoke('recovery:validate'),
  startRecovery: invoke('recovery:start'),
  cancelRecovery: invoke('recovery:cancel'),
  recoveryState: invoke('recovery:state'),
  defaultRecoveryDir: invoke('recovery:defaultDir'),
  onRecovery: subscribe('recovery:update'),
  pickFolder: invoke('dialog:pickFolder'),
  openPath: invoke('shell:openPath'),
  showItem: invoke('shell:showItem'),
  copy: invoke('clipboard:write'),
  listSnapshots: invoke('snapshots:list'),
  createSnapshot: invoke('snapshots:create'),
  deleteSnapshot: invoke('snapshots:delete'),
  restoreSnapshot: invoke('snapshots:restore'),
  onSnapshotLog: subscribe('snapshots:log'),
  runDiagnostics: invoke('diag:run'),
  windowControl: (action) => ipcRenderer.send('window:control', action),
  onWindowState: subscribe('window:state'),
  onNavigate: subscribe('nav'),
});
