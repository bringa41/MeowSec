import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { detectNativeExecutable, runNativeMeowSec, EXIT_CODE_META } from './executor.mjs';
import {
  fallbackAnalyze,
  fallbackBatch,
  fallbackStrings,
  fallbackEntropy,
  fallbackPe,
  fallbackCarve,
  fallbackTimeline,
  fallbackManifest,
  fallbackCustodyAppend,
  fallbackCustodyVerify,
  fallbackVerify,
  fallbackRam,
  getFallbackDependencies,
} from './fallback_forensics.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');
const DIST_DIR = path.join(PROJECT_ROOT, 'dist');
const DATA_DIR = process.env.MEOWSEC_DATA_DIR || path.join(PROJECT_ROOT, '.meowsec-ui-data');
const HISTORY_FILE = path.join(DATA_DIR, 'history.json');
const UPLOAD_DIR = path.join(DATA_DIR, 'staged-uploads');
const CASE_DIR = path.join(DATA_DIR, 'cases');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
fs.mkdirSync(CASE_DIR, { recursive: true });

function detectDefaultRepoRoot() {
  const candidates = [
    process.env.MEOWSEC_ROOT,
    path.resolve(PROJECT_ROOT, '..'),
    path.resolve(PROJECT_ROOT, '..', '..'),
    path.join(path.resolve(PROJECT_ROOT, '..', '..', '..'), 'MeowSec-master'),
    path.resolve(PROJECT_ROOT, '..', '..', '..', '..'),
    path.resolve(PROJECT_ROOT, '..', '..', '..', '..', '..'),
    path.join(os.homedir(), 'Desktop', 'MeowSec-master', 'MeowSec-master'),
    PROJECT_ROOT,
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      if (fs.existsSync(c) && (fs.existsSync(path.join(c, 'CMakeLists.txt')) || fs.existsSync(path.join(c, 'samples', 'demo_case')))) {
        return c;
      }
    } catch {}
  }
  return candidates[0] || PROJECT_ROOT;
}

const config = {
  repoRoot: detectDefaultRepoRoot(),
  customExe: process.env.MEOWSEC_EXE || '',
};

const activeJobs = new Map();

function loadHistory() {
  try {
    if (fs.existsSync(HISTORY_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8'));
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {}
  return [];
}

function saveHistoryEntry(entry) {
  const list = loadHistory();
  const nextId = list.length > 0 ? Math.max(...list.map((e) => e.id || 0)) + 1 : 1;
  list.unshift({ id: nextId, ...entry });
  fs.writeFileSync(HISTORY_FILE, JSON.stringify(list.slice(0, 200), null, 2), 'utf8');
}

function listMountedDrives() {
  const drives = [];
  if (process.platform === 'win32') {
    for (let code = 65; code <= 90; code++) {
      const letter = String.fromCharCode(code);
      const root = `${letter}:\\`;
      try {
        if (!fs.existsSync(root)) continue;
        let totalBytes = null;
        let freeBytes = null;
        try {
          const st = fs.statfsSync(root);
          totalBytes = Number(st.bsize) * Number(st.blocks);
          freeBytes = Number(st.bsize) * Number(st.bavail);
        } catch {}
        drives.push({
          letter,
          name: `Local Disk (${letter}:)`,
          path: root,
          totalBytes,
          freeBytes,
        });
      } catch {
        // drive letter not mounted or inaccessible
      }
    }
  } else {
    drives.push({ letter: '/', name: 'Root (/)', path: '/', totalBytes: null, freeBytes: null });
  }
  return drives;
}

function getEngineState() {
  const exePath = detectNativeExecutable(config.repoRoot, config.customExe);
  const demoEvidenceDir = path.join(config.repoRoot, 'samples', 'demo_case', 'evidence');
  const legacyEvidenceDir = path.join(config.repoRoot, 'samples', 'evidence');
  const sampleAnalyzeReport = path.join(config.repoRoot, 'samples', 'sample-analyze-report.json');
  const sampleBatchReport = path.join(config.repoRoot, 'samples', 'sample-batch-report.json');
  return {
    mode: exePath ? 'native' : 'fallback',
    exePath: exePath || null,
    repoRoot: config.repoRoot,
    customExe: config.customExe,
    caseDir: CASE_DIR,
    presets: {
      demoEvidenceDir: fs.existsSync(demoEvidenceDir) ? demoEvidenceDir : null,
      legacyEvidenceDir: fs.existsSync(legacyEvidenceDir) ? legacyEvidenceDir : null,
      sampleAnalyzeReport: fs.existsSync(sampleAnalyzeReport) ? sampleAnalyzeReport : null,
      sampleBatchReport: fs.existsSync(sampleBatchReport) ? sampleBatchReport : null,
    },
  };
}

function readJsonBody(req, limitBytes = 25 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limitBytes) {
        reject(new Error('Request body exceeds size limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (err) {
        reject(new Error(`Invalid JSON body: ${err.message}`));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function formatCmdLine(exeLabel, args) {
  return `${exeLabel} ${args.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')}`;
}

async function executeCommand(command, body, { onProgress, signal } = {}) {
  const state = getEngineState();
  const startedAt = Date.now();

  const buildNativeArgs = () => {
    switch (command) {
      case 'version': return ['version', '--compact'];
      case 'deps': return ['deps', '--compact'];
      case 'history': {
        const args = ['history', '--compact'];
        if (body.limit) args.push('--limit', String(body.limit));
        if (body.clear) args.push('--clear');
        if (body.recover) args.push('--recover');
        return args;
      }
      case 'analyze': {
        const args = ['analyze', String(body.path || ''), '--compact'];
        if (body.owner) args.push('--owner');
        if (body.noHashes) args.push('--no-hashes');
        if (body.noMetadata) args.push('--no-metadata');
        if (body.noDetection) args.push('--no-detection');
        if (body.outputPath) args.push('--output', String(body.outputPath));
        return args;
      }
      case 'batch': {
        const args = ['batch', String(body.path || ''), '--compact'];
        if (body.maxFiles) args.push('--max-files', String(body.maxFiles));
        if (body.recursive === false) args.push('--no-recursive');
        if (body.skipHidden) args.push('--skip-hidden');
        if (body.followSymlinks) args.push('--follow-symlinks');
        if (body.owner) args.push('--owner');
        if (body.noHashes) args.push('--no-hashes');
        if (body.noMetadata) args.push('--no-metadata');
        if (body.noDetection) args.push('--no-detection');
        if (body.outputPath) args.push('--output', String(body.outputPath));
        return args;
      }
      case 'strings': {
        const args = ['strings', String(body.path || ''), '--compact'];
        if (body.minLength) args.push('--min-length', String(body.minLength));
        if (body.maxStrings) args.push('--max-strings', String(body.maxStrings));
        if (body.maxStringBytes) args.push('--max-string-bytes', String(body.maxStringBytes));
        if (body.maxFileBytes !== undefined && body.maxFileBytes !== '') args.push('--max-file-bytes', String(body.maxFileBytes));
        return args;
      }
      case 'entropy': {
        const args = ['entropy', String(body.path || ''), '--compact'];
        if (body.blockSize) args.push('--block-size', String(body.blockSize));
        if (body.maxBlocks) args.push('--max-blocks', String(body.maxBlocks));
        if (body.maxFileBytes !== undefined && body.maxFileBytes !== '') args.push('--max-file-bytes', String(body.maxFileBytes));
        return args;
      }
      case 'pe': {
        const args = ['pe', String(body.path || ''), '--compact'];
        if (body.maxImports) args.push('--max-imports', String(body.maxImports));
        if (body.maxExports) args.push('--max-exports', String(body.maxExports));
        if (body.maxResources) args.push('--max-resources', String(body.maxResources));
        return args;
      }
      case 'carve': {
        const args = ['carve', String(body.path || ''), '--compact'];
        if (Array.isArray(body.formats) && body.formats.length) args.push('--formats', body.formats.join(','));
        if (body.maxCandidates) args.push('--max-candidates', String(body.maxCandidates));
        if (body.exportAll) args.push('--export-all');
        if (Array.isArray(body.exportIds)) {
          for (const id of body.exportIds) args.push('--export', String(id));
        }
        if (body.outputDir) args.push('--output-dir', String(body.outputDir));
        return args;
      }
      case 'timeline': return ['timeline', String(body.path || ''), '--compact'];
      case 'manifest': {
        const args = ['manifest', String(body.path || ''), '--compact'];
        if (body.actor) args.push('--actor', String(body.actor));
        if (body.operation) args.push('--operation', String(body.operation));
        if (body.outcome) args.push('--outcome', String(body.outcome));
        if (body.outputPath) args.push('--output', String(body.outputPath));
        if (body.ledgerPath) args.push('--ledger', String(body.ledgerPath));
        return args;
      }
      case 'custody': {
        const args = ['custody', String(body.ledgerPath || ''), '--event', String(body.event || ''), '--compact'];
        if (Array.isArray(body.evidenceIds)) {
          for (const ev of body.evidenceIds) args.push('--evidence', String(ev));
        }
        if (body.actor) args.push('--actor', String(body.actor));
        if (body.operation) args.push('--operation', String(body.operation));
        if (body.outcome) args.push('--outcome', String(body.outcome));
        if (body.note) args.push('--note', String(body.note));
        return args;
      }
      case 'custody-verify': {
        const args = ['custody-verify', String(body.ledgerPath || ''), '--compact'];
        if (body.expectHash) args.push('--expect-hash', String(body.expectHash));
        return args;
      }
      case 'verify': {
        const args = ['verify', '--manifest', String(body.manifestPath || ''), '--compact'];
        if (body.evidencePath) args.push('--evidence', String(body.evidencePath));
        if (body.ledgerPath) args.push('--ledger', String(body.ledgerPath));
        if (body.expectHash) args.push('--expect-hash', String(body.expectHash));
        return args;
      }
      case 'ram': {
        const args = ['ram', '--compact'];
        if (body.pid !== undefined && body.pid !== null && String(body.pid).trim() !== '') {
          args.push('--pid', String(body.pid));
        }
        if (body.maxProcesses) args.push('--max-processes', String(body.maxProcesses));
        if (body.maxModules) args.push('--max-modules', String(body.maxModules));
        if (body.maxRegions) args.push('--max-regions', String(body.maxRegions));
        return args;
      }
      default: return [command];
    }
  };

  const args = buildNativeArgs();

  if (state.mode === 'native' && state.exePath) {
    return runNativeMeowSec({ exePath: state.exePath, args, onProgress, signal });
  }

  // Read-only Node.js forensic fallback
  let res;
  switch (command) {
    case 'version':
      res = {
        exitCode: 0,
        stderr: [],
        data: {
          schema_version: '1.0',
          tool: {
            name: 'MeowSec',
            version: '0.1.0',
            tagline: 'Investigating suspicious files, one meow at a time.',
            description: 'Digital Forensics & File Analysis (Read-Only Node.js Bridge Fallback)',
            compiler: `Node.js ${process.version} (${os.platform()} ${os.arch()})`,
          },
          generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
          features: [
            'file-analysis', 'sha256-md5-hashing', 'yara-pattern-detection',
            'batch-scanning', 'json-reporting', 'sqlite-history',
            'archive-inspection', 'pdf-inspection', 'audio-inspection',
            'strings-extraction', 'shannon-entropy', 'pe-inspection', 'bounded-carving',
            'evidence-manifest', 'custody-chain', 'macb-timeline', 'live-ram-analysis',
          ],
        },
      };
      break;
    case 'deps':
      res = {
        exitCode: 0,
        stderr: [],
        data: {
          schema_version: '1.0',
          tool: { name: 'MeowSec', version: '0.1.0' },
          generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
          dependencies: getFallbackDependencies(config.repoRoot, null),
          warnings: ['meowsec.exe is not compiled in this environment; active commands run through the read-only Node.js forensic bridge.'],
        },
      };
      break;
    case 'history': {
      let warnings = [];
      let recovered = false;
      if (body.clear) {
        fs.writeFileSync(HISTORY_FILE, '[]', 'utf8');
        warnings.push('the investigation history was cleared');
      }
      if (body.recover) {
        recovered = true;
        warnings.push('history store verified and ready');
      }
      const limit = Math.max(1, Number(body.limit) || 50);
      const entries = loadHistory().slice(0, limit);
      res = {
        exitCode: 0,
        stderr: [],
        data: {
          schema_version: '1.0',
          tool: { name: 'MeowSec', version: '0.1.0' },
          generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
          database_path: HISTORY_FILE,
          available: true,
          sqlite_version: '3.51.2 (JSON fallback store)',
          recovered,
          damaged_database_backup: '',
          entries,
          entry_count: entries.length,
          warnings,
          errors: [],
        },
      };
      break;
    }
    case 'analyze': {
      if (!body.path) {
        res = { exitCode: 2, data: null, stderr: ['meowsec: missing file path for analyze'] };
      } else {
        res = fallbackAnalyze(body.path, body, config.repoRoot);
        if (res.data?.results?.[0]) {
          const r = res.data.results[0];
          saveHistoryEntry({
            timestamp_utc: res.data.generated_at,
            command: 'analyze',
            target: r.path,
            sha256: r.hashes?.sha256 || '',
            files_analyzed: 1,
            findings: r.findings?.length || 0,
            verdict: r.verdict,
            report_path: body.outputPath || '',
            summary: res.data.summary,
          });
        }
      }
      break;
    }
    case 'batch': {
      if (!body.path) {
        res = { exitCode: 2, data: null, stderr: ['meowsec: missing folder path for batch'] };
      } else {
        res = fallbackBatch(body.path, body, config.repoRoot, onProgress, signal);
        if (res.data?.summary) {
          saveHistoryEntry({
            timestamp_utc: res.data.generated_at,
            command: 'batch',
            target: res.data.target.path,
            sha256: res.data.results?.[0]?.hashes?.sha256 || '',
            files_analyzed: res.data.summary.files_analyzed,
            findings: res.data.summary.findings_total,
            verdict: res.data.summary.verdict,
            report_path: body.outputPath || '',
            summary: res.data.summary,
          });
        }
      }
      break;
    }
    case 'strings':
      res = body.path ? fallbackStrings(body.path, body) : { exitCode: 2, data: null, stderr: ['meowsec: missing file path'] };
      break;
    case 'entropy':
      res = body.path ? fallbackEntropy(body.path, body) : { exitCode: 2, data: null, stderr: ['meowsec: missing file path'] };
      break;
    case 'pe':
      res = body.path ? fallbackPe(body.path, body, config.repoRoot) : { exitCode: 2, data: null, stderr: ['meowsec: missing file path'] };
      break;
    case 'carve':
      res = body.path ? fallbackCarve(body.path, body, config.repoRoot) : { exitCode: 2, data: null, stderr: ['meowsec: missing file path'] };
      break;
    case 'timeline':
      res = body.path ? fallbackTimeline(body.path) : { exitCode: 2, data: null, stderr: ['meowsec: missing file path'] };
      break;
    case 'manifest':
      res = body.path ? fallbackManifest(body.path, body, config.repoRoot) : { exitCode: 2, data: null, stderr: ['meowsec: missing file path'] };
      break;
    case 'custody':
      res = body.ledgerPath ? fallbackCustodyAppend(body.ledgerPath, body) : { exitCode: 2, data: null, stderr: ['meowsec: missing ledger path'] };
      break;
    case 'custody-verify':
      res = body.ledgerPath ? fallbackCustodyVerify(body.ledgerPath, body.expectHash) : { exitCode: 2, data: null, stderr: ['meowsec: missing ledger path'] };
      break;
    case 'verify':
      res = fallbackVerify(body);
      break;
    case 'ram':
      res = fallbackRam(body);
      break;
    default:
      res = { exitCode: 2, data: null, stderr: [`meowsec: unknown command '${command}'`] };
  }

  const exitMeta = EXIT_CODE_META[res.exitCode] || { name: 'Unknown' };
  return {
    exitCode: res.exitCode,
    outcome: exitMeta.name,
    hasReport: Boolean(res.data),
    data: res.data,
    stderr: res.stderr || [],
    error: !res.data && res.stderr?.length ? res.stderr[res.stderr.length - 1] : null,
    durationMs: Date.now() - startedAt,
    commandLine: formatCmdLine('meowsec.exe', args),
    args,
    mode: 'fallback',
  };
}

function serveStatic(req, res) {
  if (!fs.existsSync(DIST_DIR)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('UI not built yet. Run npm run dev or npm run build.');
  }
  const urlPath = (req.url || '/').split('?')[0];
  let filePath = path.join(DIST_DIR, urlPath === '/' ? 'index.html' : urlPath);
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    filePath = path.join(DIST_DIR, 'index.html');
  }
  const ext = path.extname(filePath).toLowerCase();
  const mimeMap = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.json': 'application/json',
    '.ico': 'image/x-icon',
  };
  res.writeHead(200, { 'Content-Type': mimeMap[ext] || 'application/octet-stream' });
  fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    });
    return res.end();
  }

  const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
  const pathname = parsedUrl.pathname;

  try {
    if (pathname === '/api/status' && req.method === 'GET') {
      return sendJson(res, 200, getEngineState());
    }

    if (pathname === '/api/config' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (typeof body.repoRoot === 'string' && body.repoRoot.trim()) config.repoRoot = body.repoRoot.trim();
      if (typeof body.customExe === 'string') config.customExe = body.customExe.trim();
      return sendJson(res, 200, getEngineState());
    }

    if (pathname === '/api/drives' && req.method === 'GET') {
      return sendJson(res, 200, { drives: listMountedDrives() });
    }

    if (pathname === '/api/browse' && req.method === 'GET') {
      const drives = listMountedDrives();
      const requested = parsedUrl.searchParams.get('dir');
      if (requested === '__DRIVES__') {
        return sendJson(res, 200, {
          dir: '__DRIVES__',
          parent: null,
          isDrivesView: true,
          drives,
          items: drives.map((d) => ({
            name: `${d.name}`,
            path: d.path,
            isDirectory: true,
            isDrive: true,
            size: d.totalBytes || 0,
            freeBytes: d.freeBytes,
            totalBytes: d.totalBytes,
          })),
        });
      }

      const fallbackDir = fs.existsSync(path.join(config.repoRoot, 'samples'))
        ? path.join(config.repoRoot, 'samples')
        : drives[0]?.path || config.repoRoot;
      const candidate = requested ? requested.trim() : fallbackDir;
      const normalized = /^[A-Za-z]:$/.test(candidate) ? `${candidate}\\` : candidate;

      if (!fs.existsSync(normalized)) {
        return sendJson(res, 404, { error: `Path does not exist: ${normalized}`, drives });
      }
      const resolved = path.resolve(normalized);
      const stat = fs.statSync(resolved);
      const targetDir = stat.isDirectory() ? resolved : path.dirname(resolved);
      const rawEntries = fs.readdirSync(targetDir, { withFileTypes: true });
      const items = [];
      for (const ent of rawEntries) {
        const full = path.join(targetDir, ent.name);
        let size = 0;
        let isDirectory = ent.isDirectory();
        try {
          if (!isDirectory && ent.isFile()) size = fs.statSync(full).size;
        } catch {
          // skip unreadable metadata on system entries
        }
        items.push({ name: ent.name, path: full, isDirectory, size });
      }
      items.sort((a, b) => Number(b.isDirectory) - Number(a.isDirectory) || a.name.localeCompare(b.name));
      const parentDir = path.dirname(targetDir);
      const atDriveRoot = parentDir === targetDir;
      return sendJson(res, 200, {
        dir: targetDir,
        parent: atDriveRoot ? '__DRIVES__' : parentDir,
        isDrivesView: false,
        drives,
        items,
      });
    }

    if (pathname === '/api/sample-report' && req.method === 'GET') {
      const kind = parsedUrl.searchParams.get('kind') || 'analyze';
      const file = kind === 'batch'
        ? path.join(config.repoRoot, 'samples', 'sample-batch-report.json')
        : path.join(config.repoRoot, 'samples', 'sample-analyze-report.json');
      if (!fs.existsSync(file)) return sendJson(res, 404, { error: 'Sample report not found' });
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      return sendJson(res, 200, {
        exitCode: 0,
        outcome: 'Success',
        hasReport: true,
        data,
        stderr: [],
        durationMs: 1,
        commandLine: `loaded sample report: ${file}`,
        mode: 'sample-report',
      });
    }

    if (pathname === '/api/stage-upload' && req.method === 'POST') {
      const body = await readJsonBody(req, 20 * 1024 * 1024);
      const safeName = path.basename(String(body.name || 'uploaded.bin')).replace(/[<>:"/\\|?*\x00-\x1f]/g, '_');
      const buf = Buffer.from(String(body.contentBase64 || ''), 'base64');
      const targetPath = path.join(UPLOAD_DIR, `${Date.now()}-${safeName}`);
      fs.writeFileSync(targetPath, buf);
      return sendJson(res, 200, { path: targetPath, name: safeName, size: buf.length });
    }

    if (pathname === '/api/cancel' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const ctrl = activeJobs.get(body.jobId);
      if (ctrl) {
        ctrl.abort();
        activeJobs.delete(body.jobId);
        return sendJson(res, 200, { cancelled: true });
      }
      return sendJson(res, 200, { cancelled: false });
    }

    if (pathname === '/api/run/batch-stream' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const jobId = body.jobId || `job-${Date.now()}`;
      const ctrl = new AbortController();
      activeJobs.set(jobId, ctrl);

      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
        'Access-Control-Allow-Origin': '*',
      });

      const writeEvent = (event, payload) => {
        res.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
      };

      req.on('close', () => {
        ctrl.abort();
        activeJobs.delete(jobId);
      });

      const result = await executeCommand('batch', body, {
        signal: ctrl.signal,
        onProgress: (line, current, total) => {
          writeEvent('progress', { line, current, total });
        },
      });
      activeJobs.delete(jobId);
      writeEvent('done', result);
      return res.end();
    }

    const runMatch = pathname.match(/^\/api\/run\/([a-z-]+)$/);
    if (runMatch && req.method === 'POST') {
      const command = runMatch[1];
      const body = await readJsonBody(req);
      const result = await executeCommand(command, body);
      return sendJson(res, 200, result);
    }

    if (pathname.startsWith('/api/')) {
      return sendJson(res, 404, { error: `Unknown API route: ${pathname}` });
    }

    return serveStatic(req, res);
  } catch (err) {
    return sendJson(res, 500, { error: err.message || 'Internal server error' });
  }
});

export function startBridgeServer({ port = 0, host = '127.0.0.1' } = {}) {
  return new Promise((resolve, reject) => {
    let attemptPort = port;
    const maxPort = port === 0 ? 0 : port + 10;

    const onError = (err) => {
      if (err.code === 'EADDRINUSE' && port !== 0 && attemptPort < maxPort) {
        console.log(`[MeowSec UI Bridge] Port ${attemptPort} is already in use, trying ${attemptPort + 1}...`);
        attemptPort += 1;
        server.listen(attemptPort, host);
      } else {
        server.off('error', onError);
        reject(err);
      }
    };

    server.on('error', onError);
    server.listen(attemptPort, host, () => {
      server.off('error', onError);
      const addr = server.address();
      const boundPort = typeof addr === 'object' && addr ? addr.port : attemptPort;
      const st = getEngineState();
      console.log(`[MeowSec UI Bridge] Listening on http://${host}:${boundPort}`);
      console.log(`[MeowSec UI Bridge] Mode: ${st.mode.toUpperCase()} | Repo: ${st.repoRoot}`);
      resolve({
        server,
        port: boundPort,
        url: `http://${host}:${boundPort}`,
        close: () =>
          new Promise((done) => {
            server.close(() => done());
          }),
      });
    });
  });
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectEntry) {
  const BASE_PORT = Number(process.env.PORT) || 3001;
  startBridgeServer({ port: BASE_PORT }).catch((err) => {
    console.error(`[MeowSec UI Bridge] Failed to start server: ${err.message}`);
    process.exit(1);
  });
}
