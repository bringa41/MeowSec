import React, { useEffect, useState } from 'react';
import { CheckCircle2, XCircle, Settings2, RefreshCw, Save, Loader2, Cpu } from 'lucide-react';
import { updateConfig } from '../api/client';
import type { CommandResponse, DepsReport, EngineStatus, VersionReport } from '../types/meowsec';
import { CommandAuditBar } from '../components/CommandDrawer';

interface EnginesViewProps {
  engineStatus: EngineStatus | null;
  depsResponse: CommandResponse<DepsReport> | null;
  versionResponse: CommandResponse<VersionReport> | null;
  onStatusUpdated: (st: EngineStatus) => Promise<void>;
}

export function EnginesView({ engineStatus, depsResponse, versionResponse, onStatusUpdated }: EnginesViewProps) {
  const [repoRoot, setRepoRoot] = useState(engineStatus?.repoRoot || '');
  const [customExe, setCustomExe] = useState(engineStatus?.customExe || '');
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    if (engineStatus) {
      setRepoRoot(engineStatus.repoRoot || '');
      setCustomExe(engineStatus.customExe || '');
    }
  }, [engineStatus]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSavedMsg(null);
    try {
      const updated = await updateConfig({ repoRoot, customExe });
      await onStatusUpdated(updated);
      setSavedMsg(
        updated.mode === 'native'
          ? `Connected to native binary: ${updated.exePath}`
          : 'Configuration saved. Running in read-only JS bridge fallback mode until meowsec.exe is compiled.',
      );
    } finally {
      setSaving(false);
    }
  };

  const deps = depsResponse?.data?.dependencies || [];
  const ver = versionResponse?.data;

  return (
    <div className="space-y-5">
      {/* Backend Configuration */}
      <form onSubmit={handleSave} className="glass-panel rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Settings2 className="h-4 w-4 text-[#b83280]" />
            <h2 className="text-base font-semibold text-[#2b113d]">Backend Runtime & Path Configuration</h2>
          </div>
          <span
            className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase ${
              engineStatus?.mode === 'native'
                ? 'border-emerald-500/35 bg-[#cef5e3] text-[#186947]'
                : 'border-amber-500/35 bg-amber-500/15 text-[#824c0c]'
            }`}
          >
            Active Mode: {engineStatus?.mode === 'native' ? 'Native meowsec.exe' : 'JS Forensic Fallback'}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs text-[#6c4b87]">MeowSec Repository Root (`MEOWSEC_ROOT`)</label>
            <input
              type="text"
              value={repoRoot}
              onChange={(e) => setRepoRoot(e.target.value)}
              className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-[#6c4b87]">Compiled `meowsec.exe` Path (optional override)</label>
            <input
              type="text"
              value={customExe}
              onChange={(e) => setCustomExe(e.target.value)}
              placeholder="e.g. C:\...\MeowSec-Release\meowsec.exe"
              className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="submit"
            disabled={saving}
            className="btn-primary-glow inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-bold disabled:opacity-50"
          >
            {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
            Apply & Re-Probe Engines
          </button>
          {savedMsg && <span className="text-xs text-[#186947]">{savedMsg}</span>}
        </div>
      </form>

      {/* Version & Features */}
      {ver && (
        <div className="glass-panel rounded-2xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-[#b83280]" />
              <h3 className="text-sm font-semibold text-[#2b113d]">
                {ver.tool.name} v{ver.tool.version}
              </h3>
            </div>
            <span className="font-mono text-xs text-[#6c4b87]">{ver.tool.compiler}</span>
          </div>
          <p className="text-xs text-[#6c4b87]">{ver.tool.description || ver.tool.tagline}</p>
          <div className="flex flex-wrap gap-1.5 pt-1">
            {ver.features.map((feat) => (
              <span
                key={feat}
                className="rounded-md border border-pink-500/25 bg-[#ffe8f6] px-2 py-0.5 font-mono text-[11px] text-[#962266]"
              >
                {feat}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Dependencies Matrix */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-[#2b113d]">Forensic Engine & Dependency Inventory (`deps`)</h3>
          <button
            type="button"
            onClick={() => engineStatus && onStatusUpdated(engineStatus)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc] px-2.5 py-1 text-xs text-[#3c1e52] hover:border-pink-500/40"
          >
            <RefreshCw className="h-3.5 w-3.5 text-[#b83280]" /> Re-check
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {deps.map((dep) => (
            <div key={dep.name} className="glass-panel rounded-2xl p-4 space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  {dep.available ? (
                    <CheckCircle2 className="h-4 w-4 text-[#1d7851]" />
                  ) : (
                    <XCircle className="h-4 w-4 text-amber-400" />
                  )}
                  <span className="font-mono text-sm font-semibold text-[#2b113d]">{dep.name}</span>
                </div>
                <span className="rounded bg-[#f4e4fc] px-2 py-0.5 font-mono text-[10px] text-[#a82673]">
                  {dep.version || (dep.available ? 'active' : 'absent')}
                </span>
              </div>
              <div className="text-xs font-medium text-[#52326b]">{dep.purpose}</div>
              <p className="text-[11px] leading-relaxed text-[#6c4b87]">{dep.message}</p>
              {dep.path && (
                <div className="truncate rounded bg-[#fffafe] px-2 py-1 font-mono text-[10px] text-[#7c5a99]" title={dep.path}>
                  {dep.path}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      <CommandAuditBar response={depsResponse} filename="meowsec-deps.json" />
    </div>
  );
}
