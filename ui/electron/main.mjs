import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { app, BrowserWindow, dialog, ipcMain, Menu, shell } from 'electron';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Allow cozy startup chime & musicbox BGM to play immediately when MeowSec opens
app.commandLine.appendSwitch('autoplay-policy', 'no-user-gesture-required');

let mainWindow = null;
let bridgeInstance = null;

// Single-instance desktop app lock
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

async function createDesktopWindow() {
  // Store user history & staged uploads inside Electron's writable userData folder
  if (!process.env.MEOWSEC_DATA_DIR) {
    process.env.MEOWSEC_DATA_DIR = path.join(app.getPath('userData'), 'meowsec-data');
  }

  // Start the read-only forensic bridge on an ephemeral free localhost port (0)
  const { startBridgeServer } = await import('../server/index.mjs');
  bridgeInstance = await startBridgeServer({ port: 0, host: '127.0.0.1' });

  const iconFile = process.platform === 'win32'
    ? path.join(__dirname, 'icon.ico')
    : path.join(__dirname, 'icon.png');

  Menu.setApplicationMenu(null);

  mainWindow = new BrowserWindow({
    width: 1380,
    height: 860,
    minWidth: 960,
    minHeight: 640,
    title: 'MeowSec 98 — Digital Forensics & File Analysis',
    icon: iconFile,
    backgroundColor: '#f6e9f8',
    autoHideMenuBar: true,
    show: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  mainWindow.webContents.on('did-finish-load', () => {
    console.log(`[MeowSec Desktop] Window loaded cleanly: ${mainWindow?.getTitle()}`);
  });

  mainWindow.webContents.on('did-fail-load', (_event, code, desc) => {
    console.error(`[MeowSec Desktop] Failed to load (${code}): ${desc}`);
  });

  // Keep external links opening safely outside the app
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('http://127.0.0.1:') || url.startsWith('http://localhost:')) {
      return { action: 'allow' };
    }
    shell.openExternal(url).catch(() => {});
    return { action: 'deny' };
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  await mainWindow.loadURL(bridgeInstance.url);
}

ipcMain.handle('meowsec:pick-file', async () => {
  if (!mainWindow) return null;
  const res = await dialog.showOpenDialog(mainWindow, {
    title: 'MeowSec — Select Evidence File (Read-Only)',
    properties: ['openFile'],
  });
  if (res.canceled || !res.filePaths.length) return null;
  return res.filePaths[0];
});

ipcMain.handle('meowsec:pick-folder', async () => {
  if (!mainWindow) return null;
  const res = await dialog.showOpenDialog(mainWindow, {
    title: 'MeowSec — Select Evidence Folder (Read-Only)',
    properties: ['openDirectory'],
  });
  if (res.canceled || !res.filePaths.length) return null;
  return res.filePaths[0];
});

app.whenReady().then(() => {
  createDesktopWindow().catch((err) => {
    dialog.showErrorBox('MeowSec Desktop Startup Error', String(err?.stack || err));
    app.quit();
  });

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createDesktopWindow().catch(() => {});
    }
  });
});

app.on('window-all-closed', async () => {
  if (bridgeInstance) {
    try {
      await bridgeInstance.close();
    } catch {}
    bridgeInstance = null;
  }
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
