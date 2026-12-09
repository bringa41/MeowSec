import type { BrowseResponse, CommandResponse, EngineStatus } from '../types/meowsec';

export async function getEngineStatus(): Promise<EngineStatus> {
  const res = await fetch('/api/status');
  if (!res.ok) throw new Error(`Status check failed (${res.status})`);
  return res.json();
}

export async function updateConfig(payload: { repoRoot?: string; customExe?: string }): Promise<EngineStatus> {
  const res = await fetch('/api/config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Config update failed (${res.status})`);
  return res.json();
}

export async function browseDirectory(dir?: string): Promise<BrowseResponse> {
  const qs = dir ? `?dir=${encodeURIComponent(dir)}` : '';
  const res = await fetch(`/api/browse${qs}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Directory browse failed (${res.status})`);
  }
  return res.json();
}

export async function loadSampleReport<T>(kind: 'analyze' | 'batch'): Promise<CommandResponse<T>> {
  const res = await fetch(`/api/sample-report?kind=${kind}`);
  if (!res.ok) throw new Error(`Could not load sample report (${res.status})`);
  return res.json();
}

export async function stageUploadedFile(file: File): Promise<{ path: string; name: string; size: number }> {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  const contentBase64 = btoa(binary);
  const res = await fetch('/api/stage-upload', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: file.name, contentBase64 }),
  });
  if (!res.ok) throw new Error(`File upload staging failed (${res.status})`);
  return res.json();
}

export async function runCommand<T>(command: string, payload: Record<string, unknown> = {}): Promise<CommandResponse<T>> {
  const res = await fetch(`/api/run/${command}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({}));
    throw new Error(errBody.error || `Request failed (${res.status})`);
  }
  return res.json();
}

export async function cancelJob(jobId: string): Promise<void> {
  await fetch('/api/cancel', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jobId }),
  });
}

export async function runBatchStream<T>(
  payload: Record<string, unknown>,
  onProgress: (info: { line: string; current?: number; total?: number }) => void,
  signal?: AbortSignal,
): Promise<CommandResponse<T>> {
  const res = await fetch('/api/run/batch-stream', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  });
  if (!res.ok || !res.body) {
    throw new Error(`Batch stream failed (${res.status})`);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalResult: CommandResponse<T> | null = null;

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const frames = buffer.split('\n\n');
    buffer = frames.pop() || '';
    for (const frame of frames) {
      let eventType = 'message';
      let dataStr = '';
      for (const line of frame.split('\n')) {
        if (line.startsWith('event:')) eventType = line.slice(6).trim();
        else if (line.startsWith('data:')) dataStr += line.slice(5).trim();
      }
      if (!dataStr) continue;
      const parsed = JSON.parse(dataStr);
      if (eventType === 'progress') onProgress(parsed);
      else if (eventType === 'done') finalResult = parsed;
    }
  }
  if (!finalResult) throw new Error('Batch stream closed without returning a report');
  return finalResult;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / 1024 ** i;
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[i]}`;
}

export function formatHex(n: number | null | undefined, pad = 8): string {
  if (n === null || n === undefined) return '—';
  return `0x${n.toString(16).toUpperCase().padStart(pad, '0')}`;
}

export function formatUtc(ts: string | null | undefined): string {
  if (!ts) return '—';
  return ts.replace('T', ' ').replace(/Z$/, ' UTC');
}
