import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

const server = spawn(process.execPath, [path.join(root, 'server', 'index.mjs')], {
  cwd: root,
  stdio: 'inherit',
  env: { ...process.env, PORT: process.env.PORT || '3001' },
});

const viteBin = path.join(root, 'node_modules', 'vite', 'bin', 'vite.js');
const ui = spawn(process.execPath, [viteBin, '--host', '127.0.0.1', '--port', '5173'], {
  cwd: root,
  stdio: 'inherit',
});

function shutdown() {
  try { server.kill(); } catch {}
  try { ui.kill(); } catch {}
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
server.on('exit', (code) => { if (code && code !== 0) process.exit(code); });
ui.on('exit', (code) => { if (code && code !== 0) process.exit(code); });
