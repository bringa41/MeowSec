const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('meowsecDesktop', {
  isDesktop: true,
  platform: process.platform,
  openFileDialog: () => ipcRenderer.invoke('meowsec:pick-file'),
  openFolderDialog: () => ipcRenderer.invoke('meowsec:pick-folder'),
});
