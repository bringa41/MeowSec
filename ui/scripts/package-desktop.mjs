import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { packager } from '@electron/packager';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const UI_ROOT = path.resolve(__dirname, '..');
const OUTER_ROOT = path.resolve(UI_ROOT, '..', '..');
const OUT_DIR = path.join(UI_ROOT, 'release');
const FINAL_APP_DIR = path.join(OUTER_ROOT, 'MeowSec-App');
const ICON_PATH = path.join(UI_ROOT, 'electron', 'icon.ico');

// Verify dist/ exists
if (!fs.existsSync(path.join(UI_ROOT, 'dist', 'index.html'))) {
  console.error('dist/index.html is missing — run "npm run build" first.');
  process.exit(1);
}

console.log('[MeowSec Packager] Building standalone Windows Desktop App (MeowSec.exe)...');

const appPaths = await packager({
  dir: UI_ROOT,
  out: OUT_DIR,
  name: 'MeowSec',
  executableName: 'MeowSec',
  platform: 'win32',
  arch: 'x64',
  overwrite: true,
  asar: false,
  icon: ICON_PATH,
  appVersion: '0.1.0',
  win32metadata: {
    CompanyName: 'MeowSec Forensics',
    FileDescription: 'MeowSec 98 — Digital Forensics & File Analysis Desktop App',
    OriginalFilename: 'MeowSec.exe',
    ProductName: 'MeowSec 98',
    InternalName: 'MeowSec',
  },
  // Runtime uses only Node.js built-ins + prebuilt dist/ + electron/ + server/
  ignore: [
    /^\/node_modules(\/|$)/,
    /^\/src(\/|$)/,
    /^\/release(\/|$)/,
    /^\/\.meowsec-ui-data(\/|$)/,
    /^\/scripts(\/|$)/,
    /^\/tsconfig.*\.json$/,
    /^\/vite\.config\.ts$/,
    /^\/index\.html$/,
    /^\/start-ui\.bat$/,
    /^\/package-lock\.json$/,
  ],
});

const builtDir = appPaths[0];
if (fs.existsSync(FINAL_APP_DIR)) {
  fs.rmSync(FINAL_APP_DIR, { recursive: true, force: true });
}
fs.renameSync(builtDir, FINAL_APP_DIR);
try {
  fs.rmSync(OUT_DIR, { recursive: true, force: true });
} catch {}

console.log('[MeowSec Packager] Built successfully at:', FINAL_APP_DIR);
console.log('[MeowSec Packager] Executable:', path.join(FINAL_APP_DIR, 'MeowSec.exe'));
