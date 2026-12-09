import React, { useMemo, useState } from 'react';
import { History, RefreshCw, Trash2, Wrench, Search, ArrowUpRight, Loader2 } from 'lucide-react';
import { formatUtc, runCommand } from '../api/client';
import type { CommandResponse, HistoryReport } from '../types/meowsec';
import { CommandAuditBar } from '../components/CommandDrawer';
import { CopyableCode, VerdictBadge } from '../components/StatusBadges';

interface HistoryViewProps {
  historyResponse: CommandResponse<HistoryReport> | null;
  onRefresh: (opts?: { clear?: boolean; recover?: boolean }) => Promise<void>;
  onReopenTarget: (command: string, target: string) => void;
}

export function HistoryView({ historyResponse, onRefresh, onReopenTarget }: HistoryViewProps) {
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState(false);

  const report = historyResponse?.data;
  const entries = useMemo(() => {
    const list = report?.entries || [];
    if (!search.trim()) return list;
    const q = search.toLowerCase();
    return list.filter(
      (e) =>
        e.target.toLowerCase().includes(q) ||
        e.command.toLowerCase().includes(q) ||
        e.verdict.toLowerCase().includes(q) ||
        e.sha256.toLowerCase().includes(q),
    );
  }, [report, search]);

  const trigger = async (opts?: { clear?: boolean; recover?: boolean }) => {
    setBusy(true);
    try {
      await onRefresh(opts);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="glass-panel rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-[#2b113d]">Investigation History (`history`)</h2>
            <p className="text-xs text-[#6c4b87]">
              Audit log of past `analyze` and `batch` executions stored in{' '}
              <code className="text-[#a82673]">{report?.database_path || 'local history store'}</code>.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => trigger()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc]/80 px-3 py-1.5 text-xs text-[#3c1e52] hover:border-pink-500/40"
            >
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5 text-[#b83280]" />}
              Refresh
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => trigger({ recover: true })}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc]/80 px-3 py-1.5 text-xs text-[#3c1e52] hover:border-amber-500/40"
            >
              <Wrench className="h-3.5 w-3.5 text-amber-400" />
              Recover DB
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => trigger({ clear: true })}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-[#ffdce8] px-3 py-1.5 text-xs text-[#7a1638] hover:bg-rose-950/50"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear History
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#c8a9de]/80 pt-3">
          <div className="text-xs text-[#6c4b87]">
            SQLite engine: <span className="font-mono text-[#3c1e52]">{report?.sqlite_version || '—'}</span> ·{' '}
            Showing <strong className="font-mono text-[#a82673]">{entries.length}</strong> record(s)
          </div>
          <div className="relative">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#7c5a99]" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter path, command, SHA-256..."
              className="rounded-lg border border-[#7c5699] bg-[#fffafe] py-1.5 pr-3 pl-8 text-xs text-[#3c1e52]"
            />
          </div>
        </div>
      </div>

      <CommandAuditBar response={historyResponse} filename="meowsec-history.json" />

      <div className="glass-panel rounded-2xl overflow-hidden">
        {entries.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#f5e6fa] text-[11px] uppercase tracking-wider text-[#6c4b87]">
                <tr>
                  <th className="px-4 py-2.5">ID</th>
                  <th className="px-4 py-2.5">Timestamp (UTC)</th>
                  <th className="px-4 py-2.5">Command</th>
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">SHA-256</th>
                  <th className="px-4 py-2.5">Files / Findings</th>
                  <th className="px-4 py-2.5">Indicators</th>
                  <th className="px-4 py-2.5">Re-Run</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e2cdef]/80">
                {entries.map((entry) => (
                  <tr key={entry.id} className="hover:bg-[#f4e4fc]/40">
                    <td className="px-4 py-3 font-mono text-[#7c5a99]">#{entry.id}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-[#52326b] whitespace-nowrap">
                      {formatUtc(entry.timestamp_utc)}
                    </td>
                    <td className="px-4 py-3">
                      <span className="rounded bg-[#f4e4fc] px-2 py-0.5 font-mono text-[11px] text-[#a82673]">
                        {entry.command}
                      </span>
                    </td>
                    <td className="px-4 py-3 max-w-[260px] truncate font-mono text-[#3c1e52]" title={entry.target}>
                      {entry.target}
                    </td>
                    <td className="px-4 py-3">
                      {entry.sha256 ? <CopyableCode value={entry.sha256} truncate /> : <span className="text-[#7c5a99]">—</span>}
                    </td>
                    <td className="px-4 py-3 font-mono text-[#52326b] whitespace-nowrap">
                      {entry.files_analyzed} / {entry.findings}
                    </td>
                    <td className="px-4 py-3">
                      <VerdictBadge verdict={entry.verdict} />
                    </td>
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => onReopenTarget(entry.command, entry.target)}
                        className="inline-flex items-center gap-1 rounded border border-pink-500/30 bg-[#ffe8f6] px-2.5 py-1 text-[11px] font-medium text-[#962266] hover:bg-pink-500/20"
                      >
                        Open <ArrowUpRight className="h-3 w-3" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="flex flex-col items-center justify-center py-16 text-center">
            <History className="mb-2 h-8 w-8 text-slate-600" />
            <p className="text-sm font-medium text-[#52326b]">No Investigation History Yet</p>
            <p className="mt-1 text-xs text-[#7c5a99]">Run single-file analysis or batch triage to record investigations.</p>
          </div>
        )}
      </div>
    </div>
  );
}
