import React, { useState } from 'react';
import { Terminal, ChevronDown, ChevronUp, Download, Copy, Check, AlertCircle } from 'lucide-react';
import type { CommandResponse } from '../types/meowsec';

export function CommandAuditBar({
  response,
  filename = 'meowsec-report.json',
}: {
  response: CommandResponse<unknown> | null;
  filename?: string;
}) {
  const [expanded, setExpanded] = useState(false);
  const [tab, setTab] = useState<'json' | 'stderr'>('json');
  const [copied, setCopied] = useState(false);

  if (!response) return null;

  const exitBadge =
    response.exitCode === 0
      ? 'bg-[#cef5e3] text-[#186947] border-emerald-500/30'
      : response.exitCode === 4 || response.exitCode === 6
      ? 'bg-amber-500/15 text-[#824c0c] border-amber-500/30'
      : 'bg-rose-500/15 text-[#8c1a40] border-rose-500/30';

  const jsonString = response.data ? JSON.stringify(response.data, null, 2) : '';

  const copyJson = () => {
    navigator.clipboard?.writeText(jsonString);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  const downloadJson = () => {
    const blob = new Blob([jsonString + '\n'], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="glass-panel rounded-2xl">
      <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5">
        <div className="flex min-w-0 flex-1 items-center gap-2.5">
          <Terminal className="h-4 w-4 shrink-0 text-[#b83280]" />
          <code className="truncate text-xs text-[#52326b]" title={response.commandLine}>
            {response.commandLine}
          </code>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${exitBadge}`}>
            exit {response.exitCode} · {response.outcome}
          </span>
          <span className="font-mono text-[11px] text-[#6c4b87]">{response.durationMs} ms</span>
          <span className="rounded bg-[#f4e4fc] px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-[#6c4b87]">
            {response.mode}
          </span>
          {response.data != null && (
            <button
              type="button"
              onClick={downloadJson}
              className="inline-flex items-center gap-1 rounded-md border border-[#7c5699]/80 bg-[#f4e4fc]/70 px-2 py-1 text-xs text-[#3c1e52] transition hover:border-pink-500/40 hover:text-[#962266]"
            >
              <Download className="h-3.5 w-3.5" />
              JSON
            </button>
          )}
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="inline-flex items-center gap-1 rounded-md border border-[#7c5699]/80 bg-[#f4e4fc]/70 px-2.5 py-1 text-xs text-[#3c1e52] transition hover:border-pink-500/40 hover:text-[#962266]"
          >
            Inspect
            {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="border-t border-[#c8a9de]/80 p-3.5">
          <div className="mb-2.5 flex items-center justify-between gap-2">
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => setTab('json')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  tab === 'json' ? 'bg-[#ffd8ee] text-[#a82673] border border-pink-500/30' : 'text-[#6c4b87] hover:text-[#3c1e52]'
                }`}
              >
                stdout JSON
              </button>
              <button
                type="button"
                onClick={() => setTab('stderr')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  tab === 'stderr' ? 'bg-[#ffd8ee] text-[#a82673] border border-pink-500/30' : 'text-[#6c4b87] hover:text-[#3c1e52]'
                }`}
              >
                stderr ({response.stderr?.length || 0})
              </button>
            </div>
            {tab === 'json' && jsonString && (
              <button
                type="button"
                onClick={copyJson}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#7c5699] bg-[#f4e4fc] px-2.5 py-1 text-xs text-[#52326b] hover:text-[#962266]"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-[#1d7851]" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? 'Copied' : 'Copy JSON'}
              </button>
            )}
          </div>
          {tab === 'json' ? (
            jsonString ? (
              <pre className="retro-crt max-h-80 overflow-auto rounded-lg p-3 font-mono text-xs leading-relaxed text-[#ffe6f5]">
                {jsonString}
              </pre>
            ) : (
              <div className="flex items-center gap-2 rounded-lg border border-[#c8a9de] bg-[#fffafe] p-3 text-xs text-[#6c4b87]">
                <AlertCircle className="h-4 w-4 text-amber-400" />
                stdout is empty (per MeowSec contract, no JSON document was emitted).
              </div>
            )
          ) : (
            <pre className="retro-crt max-h-64 overflow-auto rounded-lg p-3 font-mono text-xs leading-relaxed text-[#ffd6ec]">
              {response.stderr?.length ? response.stderr.join('\n') : '(no stderr messages)'}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
