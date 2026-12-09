import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Cpu,
  Download,
  Lock,
  Play,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Layers,
  Box,
  Pause,
  X,
  AlertTriangle,
} from 'lucide-react';
import { formatBytes, formatUtc, runCommand } from '../api/client';
import type { CommandResponse, RamProcess, RamReport } from '../types/meowsec';
import { CommandAuditBar } from '../components/CommandDrawer';
import {
  CopyableCode,
  ForensicDisclaimerBanner,
  RetroWindowBar,
} from '../components/StatusBadges';

function exportRamJson(filename: string, payload: unknown) {
  const blob = new Blob([JSON.stringify(payload, null, 2) + '\n'], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

type SortKey = 'working_set_bytes' | 'private_bytes' | 'threads' | 'pid' | 'name';

export function RamView() {
  const [response, setResponse] = useState<CommandResponse<RamReport> | null>(null);
  const [loading, setLoading] = useState(false);
  const [inspectingPid, setInspectingPid] = useState<number | null>(null);
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [maxProcesses, setMaxProcesses] = useState(200);
  const [autoRefresh, setAutoRefresh] = useState(false);

  const [query, setQuery] = useState('');
  const [sortBy, setSortBy] = useState<SortKey>('working_set_bytes');
  const [accessFilter, setAccessFilter] = useState<'all' | 'readable' | 'limited'>('all');
  const [detailTab, setDetailTab] = useState<'modules' | 'regions'>('modules');
  const [moduleQuery, setModuleQuery] = useState('');

  const captureSnapshot = useCallback(
    async (pidToInspect?: number | null) => {
      const targetPid = pidToInspect !== undefined ? pidToInspect : selectedPid;
      if (pidToInspect !== undefined && pidToInspect !== null) {
        setInspectingPid(pidToInspect);
      } else {
        setLoading(true);
      }
      try {
        const res = await runCommand<RamReport>('ram', {
          maxProcesses,
          ...(targetPid !== null ? { pid: targetPid } : {}),
        });
        setResponse(res);
      } finally {
        setLoading(false);
        setInspectingPid(null);
      }
    },
    [maxProcesses, selectedPid],
  );

  useEffect(() => {
    captureSnapshot(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      captureSnapshot();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, captureSnapshot]);

  const report = response?.data;
  const sys = report?.system_memory;
  const summary = report?.process_summary;
  const targetDetail = report?.target_process;

  const loadPct = Math.min(100, Math.max(0, sys?.memory_load_percent ?? 0));
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - loadPct / 100);

  const filteredProcesses = useMemo<RamProcess[]>(() => {
    const list = report?.processes || [];
    const q = query.trim().toLowerCase();
    return list
      .filter((p) => {
        if (accessFilter === 'readable' && p.access_limited) return false;
        if (accessFilter === 'limited' && !p.access_limited) return false;
        if (!q) return true;
        return (
          p.name.toLowerCase().includes(q) ||
          String(p.pid).includes(q) ||
          String(p.parent_pid).includes(q) ||
          (p.executable_path || '').toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (sortBy === 'name') return a.name.localeCompare(b.name);
        if (sortBy === 'pid') return a.pid - b.pid;
        return (b[sortBy] || 0) - (a[sortBy] || 0);
      });
  }, [report?.processes, query, sortBy, accessFilter]);

  const topConsumers = useMemo(() => {
    const list = [...(report?.processes || [])]
      .sort((a, b) => b.working_set_bytes - a.working_set_bytes)
      .slice(0, 8);
    const maxWs = Math.max(1, list[0]?.working_set_bytes || 1);
    return list.map((p) => ({
      ...p,
      pctOfTop: Math.max(4, Math.round((p.working_set_bytes / maxWs) * 100)),
    }));
  }, [report?.processes]);

  const filteredModules = useMemo(() => {
    const mods = targetDetail?.modules || [];
    const q = moduleQuery.trim().toLowerCase();
    if (!q) return mods;
    return mods.filter(
      (m) =>
        m.name.toLowerCase().includes(q) ||
        m.path.toLowerCase().includes(q) ||
        m.base_address.toLowerCase().includes(q),
    );
  }, [targetDetail?.modules, moduleQuery]);

  const handleInspectPid = (pid: number) => {
    setSelectedPid(pid);
    setDetailTab('modules');
    setModuleQuery('');
    captureSnapshot(pid);
  };

  return (
    <div className="space-y-5">
      {/* Main Live RAM Console Window */}
      <section className="glass-panel overflow-hidden rounded-2xl">
        <RetroWindowBar
          title="LIVE_RAM.EXE — VOLATILE MEMORY & PROCESS INSPECTOR"
          tag={report ? `HOST: ${report.host}` : 'READ-ONLY'}
        />

        <div className="grid grid-cols-1 items-center gap-6 p-6 lg:grid-cols-12">
          {/* Left: Info + Action Bar */}
          <div className="space-y-4 lg:col-span-8">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border-[1.5px] border-[#4e2d66] bg-[#d0f5e5] px-3 py-0.5 font-pixel text-[9px] font-bold text-[#14573a]">
                <Lock className="h-3 w-3" /> READ-ONLY SNAPSHOT
              </span>
              {report?.engine && (
                <span className="rounded-full border-[1.5px] border-[#4e2d66] bg-[#e6d6ff] px-2.5 py-0.5 font-mono text-[11px] font-bold text-[#4a2666]">
                  engine: {report.engine.name} v{report.engine.version}
                </span>
              )}
              {report?.generated_at && (
                <span className="font-mono text-[11px] font-semibold text-[#7b5294]">
                  Captured: {formatUtc(report.generated_at)}
                </span>
              )}
            </div>

            <div>
              <h2 className="font-pixel text-lg font-bold text-[#321347] sm:text-xl">
                Live RAM Telemetry &amp; Process Memory Map
              </h2>
              <p className="mt-1.5 max-w-2xl text-sm font-medium leading-relaxed text-[#5c3673]">
                Inspect active physical memory pressure, running processes (PID, PPID, working set, private bytes, threads),
                loaded DLL modules, and committed virtual memory regions without writing to memory or altering any process.
              </p>
            </div>

            {/* Action controls */}
            <div className="flex flex-wrap items-center gap-2.5 pt-1">
              <button
                type="button"
                onClick={() => captureSnapshot()}
                disabled={loading}
                className="btn-primary-glow inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-extrabold disabled:opacity-60"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
                {loading ? 'Capturing Snapshot…' : 'Capture Live Snapshot'}
              </button>

              <button
                type="button"
                onClick={() => setAutoRefresh((v) => !v)}
                className={`inline-flex items-center gap-1.5 rounded-xl border-2 border-[#4e2d66] px-3.5 py-2 text-xs font-extrabold shadow-[2px_2px_0_rgba(78,45,102,0.3)] transition ${
                  autoRefresh
                    ? 'bg-[#d0f5e5] text-[#14573a]'
                    : 'bg-[#fff7fc] text-[#4a2666] hover:bg-[#ffe3f3]'
                }`}
              >
                {autoRefresh ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                {autoRefresh ? 'Auto-Refresh: ON (5s)' : 'Auto-Refresh (5s)'}
              </button>

              <label className="inline-flex items-center gap-2 rounded-xl border-2 border-[#4e2d66] bg-[#fff7fc] px-3 py-1.5 text-xs font-bold text-[#4a2666]">
                <span>Max procs:</span>
                <select
                  value={maxProcesses}
                  onChange={(e) => setMaxProcesses(Number(e.target.value))}
                  className="bg-transparent font-mono text-xs font-extrabold text-[#321347] focus:outline-none"
                >
                  <option value={50}>50</option>
                  <option value={100}>100</option>
                  <option value={200}>200</option>
                  <option value={500}>500</option>
                </select>
              </label>

              {report && (
                <button
                  type="button"
                  onClick={() => exportRamJson(`meowsec-ram-${Date.now()}.json`, report)}
                  className="inline-flex items-center gap-1.5 rounded-xl border-2 border-[#4e2d66] bg-[#f4e4fc] px-3 py-2 text-xs font-extrabold text-[#4a2666] shadow-[2px_2px_0_rgba(78,45,102,0.28)] hover:bg-[#ffe3f3]"
                >
                  <Download className="h-3.5 w-3.5" /> Export JSON
                </button>
              )}
            </div>
          </div>

          {/* Right: Retro CRT Circular RAM Gauge */}
          <div className="lg:col-span-4">
            <div className="retro-crt flex items-center gap-4 rounded-xl p-4">
              <div className="relative h-24 w-24 shrink-0">
                <svg className="h-24 w-24 -rotate-90" viewBox="0 0 100 100">
                  <circle
                    cx="50"
                    cy="50"
                    r={radius}
                    fill="none"
                    stroke="rgba(255,180,225,0.2)"
                    strokeWidth="9"
                  />
                  <circle
                    cx="50"
                    cy="50"
                    r={radius}
                    fill="none"
                    stroke={loadPct >= 85 ? '#ff7ab3' : loadPct >= 65 ? '#ffd97d' : '#6cf0c2'}
                    strokeWidth="9"
                    strokeLinecap="round"
                    strokeDasharray={circumference}
                    strokeDashoffset={dashOffset}
                    style={{ transition: 'stroke-dashoffset 0.5s ease' }}
                  />
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <span className="font-pixel text-lg font-bold text-[#fff1fa]">{loadPct}%</span>
                  <span className="font-mono text-[9px] uppercase text-[#d8b4f8]">RAM LOAD</span>
                </div>
              </div>

              <div className="min-w-0 flex-1 space-y-1.5 font-mono text-[11px]">
                <div className="flex items-center justify-between text-[#f5d0eb]">
                  <span>USED</span>
                  <strong className="text-[#ffd4f0]">{sys ? formatBytes(sys.used_physical_bytes) : '—'}</strong>
                </div>
                <div className="flex items-center justify-between text-[#f5d0eb]">
                  <span>FREE</span>
                  <strong className="text-[#6cf0c2]">{sys ? formatBytes(sys.available_physical_bytes) : '—'}</strong>
                </div>
                <div className="flex items-center justify-between text-[#f5d0eb]">
                  <span>TOTAL</span>
                  <strong className="text-white">{sys ? formatBytes(sys.total_physical_bytes) : '—'}</strong>
                </div>
                <div className="flex items-center justify-between border-t border-[#ff92c7]/30 pt-1 text-[#d8b4f8]">
                  <span>PROCS</span>
                  <strong className="text-[#ffd97d]">{summary ? summary.total_processes : '—'}</strong>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Summary Metric Cards */}
      {sys && summary && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="glass-panel rounded-xl p-3.5">
            <div className="flex items-center gap-1.5 font-pixel text-[9px] font-bold uppercase text-[#8a5ba8]">
              <Server className="h-3.5 w-3.5 text-[#c93888]" /> Physical Used
            </div>
            <div className="mt-1 font-mono text-lg font-extrabold text-[#321347]">
              {formatBytes(sys.used_physical_bytes)}
            </div>
            <div className="text-[11px] font-semibold text-[#7b5294]">
              of {formatBytes(sys.total_physical_bytes)} installed
            </div>
          </div>

          <div className="glass-panel rounded-xl p-3.5">
            <div className="flex items-center gap-1.5 font-pixel text-[9px] font-bold uppercase text-[#8a5ba8]">
              <Layers className="h-3.5 w-3.5 text-[#7d3cb5]" /> Pagefile / Commit
            </div>
            <div className="mt-1 font-mono text-lg font-extrabold text-[#321347]">
              {formatBytes(Math.max(0, sys.total_pagefile_bytes - sys.available_pagefile_bytes))}
            </div>
            <div className="text-[11px] font-semibold text-[#7b5294]">
              of {formatBytes(sys.total_pagefile_bytes)} total
            </div>
          </div>

          <div className="glass-panel rounded-xl p-3.5">
            <div className="flex items-center gap-1.5 font-pixel text-[9px] font-bold uppercase text-[#8a5ba8]">
              <Activity className="h-3.5 w-3.5 text-[#1c7550]" /> Active Processes
            </div>
            <div className="mt-1 font-mono text-lg font-extrabold text-[#321347]">
              {summary.total_processes}
            </div>
            <div className="text-[11px] font-semibold text-[#7b5294]">
              {summary.reported_processes} shown {summary.truncated ? '(capped)' : '(all)'}
            </div>
          </div>

          <div className="glass-panel rounded-xl p-3.5">
            <div className="flex items-center gap-1.5 font-pixel text-[9px] font-bold uppercase text-[#8a5ba8]">
              <ShieldAlert className="h-3.5 w-3.5 text-[#b85a14]" /> Protected / Limited
            </div>
            <div className="mt-1 font-mono text-lg font-extrabold text-[#321347]">
              {summary.access_limited_processes}
            </div>
            <div className="text-[11px] font-semibold text-[#7b5294]">
              system / PPL read-restricted
            </div>
          </div>
        </div>
      )}

      {/* Top Memory Consumers Visual Bar Chart */}
      {topConsumers.length > 0 && (
        <section className="glass-panel overflow-hidden rounded-2xl">
          <RetroWindowBar title="TOP_CONSUMERS.CHART — RESIDENT WORKING SET (TOP 8)" tag="LIVE" />
          <div className="grid grid-cols-1 gap-2.5 p-4 md:grid-cols-2">
            {topConsumers.map((proc, idx) => (
              <button
                key={`${proc.pid}-${idx}`}
                type="button"
                onClick={() => handleInspectPid(proc.pid)}
                className={`group rounded-xl border-[1.5px] p-2.5 text-left transition ${
                  selectedPid === proc.pid
                    ? 'border-[#b32d7c] bg-[#ffe3f3] shadow-[2px_2px_0_rgba(78,45,102,0.3)]'
                    : 'border-[#c4a1d9] bg-[#fff7fc] hover:border-[#4e2d66] hover:bg-[#fceaf6]'
                }`}
              >
                <div className="mb-1 flex items-center justify-between gap-2 text-xs">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="rounded border border-[#4e2d66] bg-[#e6d6ff] px-1.5 py-0.5 font-mono text-[10px] font-extrabold text-[#4a2666]">
                      PID {proc.pid}
                    </span>
                    <span className="truncate font-extrabold text-[#321347]">{proc.name}</span>
                  </div>
                  <span className="shrink-0 font-mono text-xs font-extrabold text-[#942b70]">
                    {formatBytes(proc.working_set_bytes)}
                  </span>
                </div>
                <div className="h-2.5 w-full overflow-hidden rounded-full border border-[#4e2d66]/40 bg-[#f1e1f7]">
                  <div
                    className="h-full rounded-full transition-all duration-300"
                    style={{
                      width: `${proc.pctOfTop}%`,
                      background:
                        idx === 0
                          ? 'linear-gradient(90deg, #e0529e, #a864e8)'
                          : 'linear-gradient(90deg, #ff8ac6, #c696f7)',
                    }}
                  />
                </div>
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Targeted PID Deep Inspector Panel */}
      {selectedPid !== null && (
        <section className="glass-panel overflow-hidden rounded-2xl">
          <RetroWindowBar
            title={`PID_INSPECTOR.EXE — PID ${selectedPid}${targetDetail?.process?.name ? ` (${targetDetail.process.name})` : ''}`}
            tag={inspectingPid === selectedPid ? 'INSPECTING…' : 'READ-ONLY'}
          />

          <div className="space-y-4 p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              {targetDetail ? (
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-pixel text-sm font-bold text-[#321347]">
                      {targetDetail.process.name}
                    </h3>
                    <span className="rounded-full border border-[#4e2d66] bg-[#e6d6ff] px-2 py-0.5 font-mono text-[11px] font-bold text-[#4a2666]">
                      PID {targetDetail.process.pid} · PPID {targetDetail.process.parent_pid}
                    </span>
                    <span className="rounded-full border border-[#4e2d66] bg-[#ffe0f1] px-2 py-0.5 font-mono text-[11px] font-bold text-[#85215d]">
                      {targetDetail.process.threads} threads
                    </span>
                    {targetDetail.private_rwx_region_count > 0 && (
                      <span className="rounded-full border border-[#a84d19] bg-[#ffd8bf] px-2 py-0.5 font-mono text-[11px] font-bold text-[#7d360d]">
                        {targetDetail.private_rwx_region_count} MEM_PRIVATE RWX indicator(s)
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-[#6a3f84]">
                    {targetDetail.process.executable_path ? (
                      <CopyableCode value={targetDetail.process.executable_path} label="PATH" />
                    ) : (
                      <span>(Executable path hidden — protected or system process)</span>
                    )}
                  </div>
                </div>
              ) : (
                <div className="text-sm font-bold text-[#6a3f84]">
                  Querying read-only process telemetry for PID {selectedPid}…
                </div>
              )}

              <button
                type="button"
                onClick={() => setSelectedPid(null)}
                className="inline-flex items-center gap-1 rounded-lg border-[1.5px] border-[#4e2d66] bg-[#fff7fc] px-2.5 py-1 text-xs font-bold text-[#4a2666] hover:bg-[#ffe3f3]"
              >
                <X className="h-3.5 w-3.5" /> Close Inspector
              </button>
            </div>

            {targetDetail && (
              <>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <div className="well-recessed rounded-xl p-3">
                    <div className="text-[10px] font-bold uppercase text-[#7b5294]">Working Set</div>
                    <div className="font-mono text-sm font-extrabold text-[#321347]">
                      {formatBytes(targetDetail.process.working_set_bytes)}
                    </div>
                  </div>
                  <div className="well-recessed rounded-xl p-3">
                    <div className="text-[10px] font-bold uppercase text-[#7b5294]">Peak Working Set</div>
                    <div className="font-mono text-sm font-extrabold text-[#321347]">
                      {formatBytes(targetDetail.process.peak_working_set_bytes)}
                    </div>
                  </div>
                  <div className="well-recessed rounded-xl p-3">
                    <div className="text-[10px] font-bold uppercase text-[#7b5294]">Private Bytes</div>
                    <div className="font-mono text-sm font-extrabold text-[#321347]">
                      {formatBytes(targetDetail.process.private_bytes)}
                    </div>
                  </div>
                  <div className="well-recessed rounded-xl p-3">
                    <div className="text-[10px] font-bold uppercase text-[#7b5294]">Loaded Modules</div>
                    <div className="font-mono text-sm font-extrabold text-[#321347]">
                      {targetDetail.total_modules}
                    </div>
                  </div>
                </div>

                {targetDetail.warnings.length > 0 && (
                  <div className="space-y-1 rounded-xl border border-[#c48a2b] bg-[#fff3d6] p-3 text-xs font-semibold text-[#754908]">
                    {targetDetail.warnings.map((w, i) => (
                      <div key={i} className="flex items-start gap-2">
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>{w}</span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Detail Tabs */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#d5b5e8] pb-2.5">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setDetailTab('modules')}
                      className={`inline-flex items-center gap-1.5 rounded-lg border-[1.5px] px-3 py-1.5 text-xs font-extrabold transition ${
                        detailTab === 'modules'
                          ? 'border-[#4e2d66] bg-[#ffd8ee] text-[#321347] shadow-[2px_2px_0_rgba(78,45,102,0.28)]'
                          : 'border-transparent bg-[#f4e4fc] text-[#5c3673] hover:border-[#4e2d66]'
                      }`}
                    >
                      <Box className="h-3.5 w-3.5" /> Loaded Modules ({targetDetail.modules.length})
                    </button>
                    <button
                      type="button"
                      onClick={() => setDetailTab('regions')}
                      className={`inline-flex items-center gap-1.5 rounded-lg border-[1.5px] px-3 py-1.5 text-xs font-extrabold transition ${
                        detailTab === 'regions'
                          ? 'border-[#4e2d66] bg-[#ffd8ee] text-[#321347] shadow-[2px_2px_0_rgba(78,45,102,0.28)]'
                          : 'border-transparent bg-[#f4e4fc] text-[#5c3673] hover:border-[#4e2d66]'
                      }`}
                    >
                      <Cpu className="h-3.5 w-3.5" /> Virtual Regions ({targetDetail.regions.length})
                    </button>
                  </div>

                  {detailTab === 'modules' && targetDetail.modules.length > 0 && (
                    <div className="relative">
                      <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[#8a5ba8]" />
                      <input
                        type="text"
                        value={moduleQuery}
                        onChange={(e) => setModuleQuery(e.target.value)}
                        placeholder="Filter DLLs / paths…"
                        className="rounded-lg border-[1.5px] border-[#4e2d66] bg-[#fff7fc] py-1 pl-8 pr-3 text-xs font-semibold text-[#321347] placeholder-[#946eb0]"
                      />
                    </div>
                  )}
                </div>

                {detailTab === 'modules' && (
                  <div className="max-h-72 overflow-auto rounded-xl border-[1.5px] border-[#c4a1d9]">
                    {filteredModules.length === 0 ? (
                      <div className="p-6 text-center text-xs font-semibold text-[#7b5294]">
                        {targetDetail.modules.length === 0
                          ? 'No modules visible for this process (protected process or privilege boundary).'
                          : 'No modules match your search filter.'}
                      </div>
                    ) : (
                      <table className="w-full text-left text-xs">
                        <thead className="sticky top-0 bg-[#f4e4fc] font-pixel text-[9px] uppercase text-[#4a2666]">
                          <tr>
                            <th className="px-3 py-2">Module</th>
                            <th className="px-3 py-2">Base Address</th>
                            <th className="px-3 py-2 text-right">Size</th>
                            <th className="px-3 py-2">Image Path</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#ebd6f7] font-mono text-[11px]">
                          {filteredModules.map((mod, idx) => (
                            <tr key={`${mod.base_address}-${idx}`} className="hover:bg-[#fceaf6]">
                              <td className="px-3 py-1.5 font-bold text-[#321347]">{mod.name}</td>
                              <td className="px-3 py-1.5 text-[#7d3cb5]">{mod.base_address}</td>
                              <td className="px-3 py-1.5 text-right text-[#5c3673]">{formatBytes(mod.size_bytes)}</td>
                              <td className="max-w-md truncate px-3 py-1.5 text-[#6a3f84]" title={mod.path}>
                                {mod.path}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}

                {detailTab === 'regions' && (
                  <div className="max-h-72 overflow-auto rounded-xl border-[1.5px] border-[#c4a1d9]">
                    {targetDetail.regions.length === 0 ? (
                      <div className="p-6 text-center text-xs font-semibold text-[#7b5294]">
                        Page-level committed virtual regions (<code className="font-mono">VirtualQueryEx</code>) are populated automatically when running the native C++23 <code className="font-mono">meowsec.exe ram --pid {selectedPid}</code> engine.
                      </div>
                    ) : (
                      <table className="w-full text-left text-xs">
                        <thead className="sticky top-0 bg-[#f4e4fc] font-pixel text-[9px] uppercase text-[#4a2666]">
                          <tr>
                            <th className="px-3 py-2">Base Address</th>
                            <th className="px-3 py-2 text-right">Size</th>
                            <th className="px-3 py-2">Type</th>
                            <th className="px-3 py-2">Protection</th>
                            <th className="px-3 py-2">Observation</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#ebd6f7] font-mono text-[11px]">
                          {targetDetail.regions.map((reg, idx) => (
                            <tr
                              key={`${reg.base_address}-${idx}`}
                              className={reg.private_rwx ? 'bg-[#fff0e0]' : 'hover:bg-[#fceaf6]'}
                            >
                              <td className="px-3 py-1.5 text-[#7d3cb5]">{reg.base_address}</td>
                              <td className="px-3 py-1.5 text-right text-[#321347]">{formatBytes(reg.size_bytes)}</td>
                              <td className="px-3 py-1.5 text-[#5c3673]">{reg.type}</td>
                              <td className="px-3 py-1.5 text-[#321347]">{reg.protect}</td>
                              <td className="px-3 py-1.5">
                                {reg.private_rwx ? (
                                  <span className="rounded border border-[#a84d19] bg-[#ffd8bf] px-1.5 py-0.5 text-[10px] font-bold text-[#7d360d]">
                                    MEM_PRIVATE RWX
                                  </span>
                                ) : (
                                  <span className="text-[#8a5ba8]">{reg.state}</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </section>
      )}

      {/* Searchable Live Processes Table */}
      <section className="glass-panel overflow-hidden rounded-2xl">
        <RetroWindowBar
          title="PROCESS_TABLE.DAT — ACTIVE HOST PROCESSES"
          tag={`${filteredProcesses.length} SHOWN`}
        />

        <div className="space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative min-w-[240px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#8a5ba8]" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search processes by name, PID, PPID, or executable path…"
                className="w-full rounded-xl border-2 border-[#4e2d66] bg-[#fff7fc] py-2 pl-9 pr-3 text-xs font-semibold text-[#321347] placeholder-[#946eb0] focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(['all', 'readable', 'limited'] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setAccessFilter(mode)}
                  className={`rounded-lg border-[1.5px] px-2.5 py-1 text-[11px] font-extrabold capitalize transition ${
                    accessFilter === mode
                      ? 'border-[#4e2d66] bg-[#ffd8ee] text-[#321347]'
                      : 'border-[#c4a1d9] bg-[#fff7fc] text-[#6a3f84] hover:bg-[#fceaf6]'
                  }`}
                >
                  {mode === 'all' ? 'All' : mode === 'readable' ? 'Full Path' : 'Restricted'}
                </button>
              ))}

              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as SortKey)}
                aria-label="Sort processes by"
                className="rounded-lg border-[1.5px] border-[#4e2d66] bg-[#f4e4fc] px-2.5 py-1 text-[11px] font-extrabold text-[#4a2666]"
              >
                <option value="working_set_bytes">Sort: Working Set</option>
                <option value="private_bytes">Sort: Private Bytes</option>
                <option value="threads">Sort: Threads</option>
                <option value="pid">Sort: PID</option>
                <option value="name">Sort: Name</option>
              </select>
            </div>
          </div>

          <div className="max-h-[480px] overflow-auto rounded-xl border-[1.5px] border-[#c4a1d9]">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 z-10 bg-[#f4e4fc] font-pixel text-[9px] uppercase text-[#4a2666]">
                <tr>
                  <th className="px-3 py-2.5">PID</th>
                  <th className="px-3 py-2.5">PPID</th>
                  <th className="px-3 py-2.5">Process</th>
                  <th className="px-3 py-2.5 text-right">Working Set</th>
                  <th className="px-3 py-2.5 text-right">Private Bytes</th>
                  <th className="px-3 py-2.5 text-right">Threads</th>
                  <th className="px-3 py-2.5">Executable Path</th>
                  <th className="px-3 py-2.5 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#ebd6f7]">
                {filteredProcesses.map((proc) => {
                  const isSelected = selectedPid === proc.pid;
                  return (
                    <tr
                      key={proc.pid}
                      onClick={() => handleInspectPid(proc.pid)}
                      className={`cursor-pointer transition ${
                        isSelected ? 'bg-[#ffe3f3]' : 'hover:bg-[#fceaf6]'
                      }`}
                    >
                      <td className="px-3 py-2 font-mono font-extrabold text-[#7d3cb5]">{proc.pid}</td>
                      <td className="px-3 py-2 font-mono text-[#7b5294]">{proc.parent_pid}</td>
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-1.5">
                          <span className="font-bold text-[#321347]">{proc.name}</span>
                          {proc.access_limited && (
                            <span
                              className="rounded border border-[#c4a1d9] bg-[#f4e4fc] px-1 py-0.5 font-mono text-[9px] font-bold text-[#7b5294]"
                              title="Read-only metadata partially restricted by OS privilege boundary"
                            >
                              PPL
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2 text-right font-mono font-extrabold text-[#942b70]">
                        {formatBytes(proc.working_set_bytes)}
                      </td>
                      <td className="px-3 py-2 text-right font-mono text-[#5c3673]">
                        {formatBytes(proc.private_bytes)}
                      </td>
                      <td className="px-3 py-2 text-right font-mono text-[#5c3673]">{proc.threads}</td>
                      <td
                        className="max-w-[280px] truncate px-3 py-2 font-mono text-[11px] text-[#6a3f84]"
                        title={proc.executable_path || 'Protected / System process'}
                      >
                        {proc.executable_path || '—'}
                      </td>
                      <td className="px-3 py-2 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleInspectPid(proc.pid);
                          }}
                          className="rounded-lg border-[1.5px] border-[#4e2d66] bg-[#fff7fc] px-2.5 py-1 font-pixel text-[9px] font-bold text-[#4a2666] shadow-[1px_1px_0_rgba(78,45,102,0.3)] hover:bg-[#ffd8ee]"
                        >
                          {inspectingPid === proc.pid ? '…' : 'Inspect'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
                {filteredProcesses.length === 0 && (
                  <tr>
                    <td colSpan={8} className="px-4 py-8 text-center text-xs font-semibold text-[#7b5294]">
                      {loading ? 'Capturing live RAM snapshot…' : 'No processes match your search filter.'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {report?.warnings && report.warnings.length > 0 && (
        <div className="rounded-xl border border-[#c4a1d9] bg-[#f8edfc] px-4 py-3 text-xs font-semibold text-[#5c3673]">
          {report.warnings.map((w, i) => (
            <div key={i}>• {w}</div>
          ))}
        </div>
      )}

      <CommandAuditBar response={response} filename="meowsec-ram.json" />
      <ForensicDisclaimerBanner
        text={
          report?.disclaimer?.join(' ') ||
          'Live RAM inspection is strictly read-only. Volatile observations are indicators requiring human verification, never verdicts.'
        }
      />
    </div>
  );
}
