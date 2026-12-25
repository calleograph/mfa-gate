const { contextBridge, ipcRenderer } = require('electron');
const call = (name) => (value) => ipcRenderer.invoke(name, value);
contextBridge.exposeInMainWorld('vpn', {
  ...Object.fromEntries(['start', 'import', 'choose', 'remove', 'connect', 'answer', 'disconnect', 'log', 'theme'].map((n) => [n, call(n)])),
  on: (channel, fn) => { if (['status', 'service', 'profiles', 'log'].includes(channel)) ipcRenderer.on(channel, (_e, v) => fn(v)); },
});
