import React from 'react';
import {
  FileSearch,
  FolderSearch,
  Sparkles,
  ShieldCheck,
  Cpu,
  Clock,
  ArrowRight,
  FileJson,
  HardDrive,
  AlertTriangle,
  Archive,
  Image as ImageIcon,
  Volume2,
  Binary,
  Lock,
  Activity,
} from 'lucide-react';
import { formatUtc } from '../api/client';
import type { ActiveView, DeepDiveTab, DependencyInfo, EngineStatus, HistoryEntry } from '../types/meowsec';
import { ForensicDisclaimerBanner, RetroWindowBar, VerdictBadge } from '../components/StatusBadges';

interface DashboardViewProps {
  engineStatus: EngineStatus | null;
  dependencies: DependencyInfo[];
  recentHistory: HistoryEntry[];
  onNavigate: (view: ActiveView) => void;
  onRunDemoBatch: () => void;
  onQuickAnalyzePath: (filePath: string) => void;
  onLaunchDeepDive: (tab: DeepDiveTab, filePath: string) => void;
  onLoadSampleReport: (kind: 'analyze' | 'batch') => void;
  onOpenPalette: () => void;
}

export function DashboardView({
  engineStatus,
  dependencies,
  recentHistory,
  onNavigate,
  onRunDemoBatch,
  onQuickAnalyzePath,
  onLaunchDeepDive,
  onLoadSampleReport,
}: DashboardViewProps) {
  const totalDeps = dependencies.length || 9;
  const availableCount = dependencies.filter((d) => d.available).length;
  const readyPct = Math.round((availableCount / totalDeps) * 100);
  const demoDir = engineStatus?.presets.demoEvidenceDir;

  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - availableCount / totalDeps);

  const workflowCards = [
    {
      phase: '01 · INTAKE',
      title: 'Single File Dossier',
      desc: 'Magic-byte ID, SHA-256/MD5 digests, EXIF/PDF/ZIP/WAV structure, and explainable indicators.',
      cta: 'Open analyze',
      headerBg: 'bg-[#ffd8ee]',
      iconCls: 'border-[#4e2d66] bg-[#fff7fc] text-[#b32d7c]',
      ctaCls: 'text-[#a82673]',
      Icon: FileSearch,
      view: 'analyze' as ActiveView,
    },
    {
      phase: '02 · TRIAGE',
      title: 'Folder Triage (Batch)',
      desc: 'Recursive folder sweeps with live progress, SHA-256 duplicate grouping, and severity bars.',
      cta: 'Open batch',
      headerBg: 'bg-[#e6d6ff]',
      iconCls: 'border-[#4e2d66] bg-[#fff7fc] text-[#6d37b8]',
      ctaCls: 'text-[#6532ab]',
      Icon: FolderSearch,
      view: 'batch' as ActiveView,
    },
    {
      phase: '03 · DEEP DIVE',
      title: 'Binary Deep Dives',
      desc: 'Extract ASCII/UTF-16 strings, plot block Shannon entropy, inspect PE headers, or carve files.',
      cta: 'Open deep dives',
      headerBg: 'bg-[#f4d4ff]',
      iconCls: 'border-[#4e2d66] bg-[#fff7fc] text-[#8d30ab]',
      ctaCls: 'text-[#842ca1]',
      Icon: Cpu,
      view: 'deepdives' as ActiveView,
    },
    {
      phase: '04 · INTEGRITY',
      title: 'Custody & MACB',
      desc: 'Register manifests, append hash-chained custody events, detect tampering, and inspect NTFS timelines.',
      cta: 'Open integrity',
      headerBg: 'bg-[#d0f5e5]',
      iconCls: 'border-[#4e2d66] bg-[#fff7fc] text-[#1c7550]',
      ctaCls: 'text-[#186947]',
      Icon: ShieldCheck,
      view: 'integrity' as ActiveView,
    },
    {
      phase: '05 · LIVE RAM',
      title: 'Live Memory (RAM)',
      desc: 'Read-only live host RAM telemetry, active process working set ranking, and PID module/region inspection.',
      cta: 'Open live RAM',
      headerBg: 'bg-[#ffd8bf]',
      iconCls: 'border-[#4e2d66] bg-[#fff7fc] text-[#9e3f0f]',
      ctaCls: 'text-[#8c360b]',
      Icon: Activity,
      view: 'ram' as ActiveView,
    },
  ];

  const demoArtifacts = [
    {
      name: 'receipt_scan.jpg',
      note: 'PNG disguised as .jpg (MS-EXT-001)',
      action: 'analyze' as const,
      tag: 'Mismatch',
      tagCls: 'bg-[#ffd8bf] text-[#7d360d] border-[#a84d19]',
      Icon: ImageIcon,
    },
    {
      name: 'case_bundle.zip',
      note: 'ZIP with ../escape_demo.txt traversal',
      action: 'analyze' as const,
      tag: 'Traversal',
      tagCls: 'bg-[#ffc7da] text-[#781434] border-[#a1224b]',
      Icon: Archive,
    },
    {
      name: 'camera_evidence.jpg',
      note: 'JPEG with synthetic EXIF & GPS tags',
      action: 'analyze' as const,
      tag: 'EXIF/GPS',
      tagCls: 'bg-[#ffd6ec] text-[#85215d] border-[#b54586]',
      Icon: ImageIcon,
    },
    {
      name: 'voice_memo.wav',
      note: '44.1 kHz stereo PCM audio container',
      action: 'analyze' as const,
      tag: 'MediaInfo',
      tagCls: 'bg-[#e6d6ff] text-[#4e2687] border-[#7c53b8]',
      Icon: Volume2,
    },
    {
      name: 'memory_slice.bin',
      note: 'ASCII + UTF-16LE tokens & 3 carved files',
      action: 'carve' as const,
      tag: 'Carve ×3',
      tagCls: 'bg-[#f4d4ff] text-[#6d2287] border-[#994bb5]',
      Icon: Binary,
    },
    {
      name: 'utility_stub.bin',
      note: 'Synthetic PE32 executable & .text',
      action: 'pe' as const,
      tag: 'PE32',
      tagCls: 'bg-[#d0f5e5] text-[#14573a] border-[#27855c]',
      Icon: Cpu,
    },
  ];

  return (
    <div className="space-y-5">
      {/* Main Retro 98 Hero Window */}
      <section className="glass-panel overflow-hidden rounded-2xl">
        <RetroWindowBar title="MEOWSEC_98.EXE — DIGITAL FORENSICS CONSOLE" tag="SCHEMA 1.1" />
        <div className="grid grid-cols-1 items-center gap-6 p-6 lg:grid-cols-12">
          <div className="space-y-4 lg:col-span-8">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border-[1.5px] border-[#4e2d66] bg-[#ffe0f1] px-3 py-0.5 font-pixel text-[9px] font-bold text-[#7d1f59]">
                ♥ COZY RETRO WORKBENCH
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border-[1.5px] border-[#27855c] bg-[#d2f7e6] px-2.5 py-0.5 font-mono text-[11px] font-bold text-[#14573a]">
                <Lock className="h-3 w-3" />
                Zero-Mutation Read-Only
              </span>
            </div>

            <div className="space-y-1.5">
              <h1 className="font-display text-2xl font-bold text-[#2b113d] sm:text-4xl">
                MeowSec Digital Forensics Console
              </h1>
              <p className="max-w-2xl text-sm font-medium leading-relaxed text-[#5e3d78]">
                Inspect files, archives, PE headers, Shannon entropy, embedded artifacts, and hash-chained custody
                ledgers across every disk on your computer — without altering a single byte.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              {demoDir && (
                <button
                  type="button"
                  onClick={onRunDemoBatch}
                  className="btn-primary-glow inline-flex items-center gap-2 rounded-xl px-4.5 py-2.5 text-xs font-bold sm:text-sm"
                >
                  <Sparkles className="h-4 w-4" />
                  Run Demo Case (M17 · 9 Files)
                </button>
              )}
              <button
                type="button"
                onClick={() => onNavigate('analyze')}
                className="inline-flex items-center gap-2 rounded-xl border-2 border-[#4e2d66] bg-[#f7ebfc] px-4 py-2.5 text-xs font-bold text-[#35184a] shadow-[3px_3px_0_#4e2d66] transition hover:-translate-x-[1px] hover:-translate-y-[1px] hover:bg-[#ffe8f6] sm:text-sm"
              >
                <FileSearch className="h-4 w-4 text-[#a82673]" />
                Analyze Single File
              </button>
            </div>
          </div>

          {/* Cute Retro CRT Engine Readiness Pod */}
          <div className="lg:col-span-4">
            <div className="retro-crt flex items-center gap-4 rounded-xl p-4 sm:p-5">
              <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
                <svg viewBox="0 0 108 108" className="h-24 w-24 -rotate-90">
                  <circle cx="54" cy="54" r={radius} fill="none" stroke="rgba(255,255,255,0.14)" strokeWidth="8" />
                  <circle
                    cx="54"
                    cy="54"
                    r={radius}
                    fill="none"
                    stroke="url(#readyGrad)"
                    strokeWidth="8"
                    strokeLinecap="round"
                    strokeDasharray={circumference}
                    strokeDashoffset={dashOffset}
                    className="transition-all duration-700"
                  />
                  <defs>
                    <linearGradient id="readyGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                      <stop offset="0%" stopColor="#ffc2e2" />
                      <stop offset="55%" stopColor="#f472b6" />
                      <stop offset="100%" stopColor="#d8b4fe" />
                    </linearGradient>
                  </defs>
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <span className="font-pixel text-sm font-bold text-[#ffe6f5]">{readyPct}%</span>
                  <span className="font-pixel text-[8px] uppercase text-[#f9a8d4]">READY</span>
                </div>
              </div>

              <div className="min-w-0 flex-1 space-y-2 text-xs">
                <div>
                  <div className="font-pixel text-[8px] uppercase tracking-wider text-[#f9a8d4]">RUNTIME</div>
                  <div className="mt-0.5 font-display text-sm font-bold text-white">
                    {engineStatus?.mode === 'native' ? 'Native C++23' : 'Read-Only JS Bridge'}
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2 border-t border-pink-300/25 pt-2 font-mono text-[11px]">
                  <div>
                    <div className="text-[10px] text-purple-200/75">Engines</div>
                    <div className="font-bold text-[#ffd1ea]">
                      {availableCount}/{totalDeps}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-purple-200/75">Runs</div>
                    <div className="font-bold text-white">{recentHistory.length}</div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <ForensicDisclaimerBanner />

      {/* 5 Retro Mini-Window Workflow Modules */}
      <section className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-5">
        {workflowCards.map((card) => {
          const Icon = card.Icon;
          return (
            <button
              key={card.phase}
              type="button"
              onClick={() => onNavigate(card.view)}
              className="glass-panel-interactive group flex flex-col justify-between overflow-hidden rounded-2xl text-left"
            >
              <div className={`flex items-center justify-between border-b-2 border-[#4e2d66] px-4 py-2 ${card.headerBg}`}>
                <span className="font-pixel text-[9px] font-bold text-[#3a1852]">{card.phase}</span>
                <span className="font-pixel text-[9px] text-[#5e367a]">★</span>
              </div>
              <div className="flex flex-1 flex-col justify-between p-4.5">
                <div className="space-y-2.5">
                  <div className={`flex h-9 w-9 items-center justify-center rounded-xl border-2 shadow-[2px_2px_0_#4e2d66] ${card.iconCls}`}>
                    <Icon className="h-4.5 w-4.5" />
                  </div>
                  <div>
                    <h3 className="font-display text-base font-bold text-[#2b113d]">{card.title}</h3>
                    <p className="mt-1 text-xs font-medium leading-relaxed text-[#62407c]">{card.desc}</p>
                  </div>
                </div>
                <div className={`mt-4 inline-flex items-center gap-1.5 text-xs font-bold ${card.ctaCls}`}>
                  <span>{card.cta}</span>
                  <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-1" />
                </div>
              </div>
            </button>
          );
        })}
      </section>

      {/* Bento Row 2: Evidence Deck + Engine Matrix */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="glass-panel overflow-hidden rounded-2xl lg:col-span-8">
          <RetroWindowBar title="CASE_2026_M17 — SYNTHETIC EVIDENCE DECK" accent="lavender" />
          <div className="space-y-4 p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold text-[#62407c]">
                Click any harmless fixture to inspect immediately, or load golden JSON reports:
              </p>
              <div className="flex flex-wrap gap-2">
                {engineStatus?.presets.sampleAnalyzeReport && (
                  <button
                    type="button"
                    onClick={() => onLoadSampleReport('analyze')}
                    className="inline-flex items-center gap-1.5 rounded-lg border-[1.5px] border-[#4e2d66] bg-[#ffe8f6] px-2.5 py-1 text-[11px] font-bold text-[#4a2063] shadow-[2px_2px_0_rgba(78,45,102,0.25)] hover:bg-[#ffd6ec]"
                  >
                    <FileJson className="h-3.5 w-3.5 text-[#a82673]" />
                    Sample Analyze
                  </button>
                )}
                {engineStatus?.presets.sampleBatchReport && (
                  <button
                    type="button"
                    onClick={() => onLoadSampleReport('batch')}
                    className="inline-flex items-center gap-1.5 rounded-lg border-[1.5px] border-[#4e2d66] bg-[#ede0ff] px-2.5 py-1 text-[11px] font-bold text-[#4a2063] shadow-[2px_2px_0_rgba(78,45,102,0.25)] hover:bg-[#e1ccff]"
                  >
                    <FileJson className="h-3.5 w-3.5 text-[#6d37b8]" />
                    Sample Batch
                  </button>
                )}
              </div>
            </div>

            {demoDir ? (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {demoArtifacts.map((item) => {
                  const Icon = item.Icon;
                  const full = `${demoDir}\\${item.name}`;
                  return (
                    <button
                      key={item.name}
                      type="button"
                      onClick={() => {
                        if (item.action === 'analyze') onQuickAnalyzePath(full);
                        else onLaunchDeepDive(item.action, full);
                      }}
                      className="well-recessed group flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-left transition hover:bg-[#fff6fc]"
                    >
                      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border-[1.5px] border-[#4e2d66] bg-[#fff9fd] text-[#8d30ab] group-hover:bg-[#ffe3f3]">
                        <Icon className="h-4 w-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-mono text-xs font-bold text-[#2e1242]">
                            {item.name}
                          </span>
                          <span className={`shrink-0 rounded border px-1.5 py-0.5 font-pixel text-[8px] font-bold uppercase ${item.tagCls}`}>
                            {item.tag}
                          </span>
                        </div>
                        <div className="mt-0.5 truncate text-[11px] font-medium text-[#6c4b87]">{item.note}</div>
                      </div>
                      <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#8a65a6] transition group-hover:translate-x-0.5 group-hover:text-[#a82673]" />
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="well-recessed rounded-xl p-4 text-xs text-[#62407c]">
                Configure the MeowSec repository path in <strong>Engines & Config</strong> to enable demo fixtures.
              </div>
            )}
          </div>
        </div>

        {/* 9-Engine Readiness Matrix */}
        <div className="glass-panel flex flex-col overflow-hidden rounded-2xl lg:col-span-4">
          <RetroWindowBar title="ENGINE_MATRIX.SYS" accent="mint" />
          <div className="flex flex-1 flex-col justify-between space-y-4 p-5">
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-2">
                {dependencies.map((d) => (
                  <div
                    key={d.name}
                    title={`${d.name}: ${d.message}`}
                    className="well-recessed flex items-center gap-2 rounded-lg px-2.5 py-1.5 font-mono text-[11px] font-semibold text-[#36194d]"
                  >
                    <span
                      className={`h-2 w-2 shrink-0 rounded-full border border-[#4e2d66] ${
                        d.available ? 'bg-[#6ee7b7]' : 'bg-[#ffd36e]'
                      }`}
                    />
                    <span className="truncate">{d.name}</span>
                  </div>
                ))}
              </div>

              {engineStatus?.mode !== 'native' && (
                <div className="flex items-start gap-2 rounded-xl border-[1.5px] border-[#9e6816] bg-[#fff4d4] p-3 text-[11px] font-medium leading-relaxed text-[#6b4408]">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#a86a0d]" />
                  <span>
                    <code>meowsec.exe</code> is not compiled yet. Commands run via the read-only Node.js bridge on real
                    files.
                  </span>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => onNavigate('engines')}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl border-2 border-[#4e2d66] bg-[#f4e4fc] px-3 py-2 text-xs font-bold text-[#35184a] shadow-[3px_3px_0_#4e2d66] transition hover:bg-[#ffe3f3]"
            >
              <HardDrive className="h-3.5 w-3.5 text-[#9c2d74]" />
              Configure Binary & Engines
            </button>
          </div>
        </div>
      </section>

      {/* Recent Investigation Runs */}
      <section className="glass-panel overflow-hidden rounded-2xl">
        <RetroWindowBar title="RECENT_RUNS.LOG" />
        <div className="space-y-3 p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-[#a82673]" />
              <h3 className="font-display text-sm font-bold text-[#2b113d]">Recent Investigation Runs</h3>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="inline-flex items-center gap-1 text-xs font-bold text-[#a82673] hover:underline"
            >
              Full audit log <ArrowRight className="h-3 w-3" />
            </button>
          </div>

          {recentHistory.length > 0 ? (
            <div className="overflow-x-auto rounded-xl border-[1.5px] border-[#4e2d66]">
              <table className="w-full text-left text-xs">
                <thead className="border-b-[1.5px] border-[#4e2d66] bg-[#f4e3fa] font-pixel text-[9px] uppercase text-[#4e2d66]">
                  <tr>
                    <th className="px-3 py-2.5">Timestamp</th>
                    <th className="px-3 py-2.5">Command</th>
                    <th className="px-3 py-2.5">Target</th>
                    <th className="px-3 py-2.5">Files</th>
                    <th className="px-3 py-2.5">Findings</th>
                    <th className="px-3 py-2.5">Indicator</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#dfcaec] bg-[#fffafe]">
                  {recentHistory.slice(0, 5).map((h) => (
                    <tr key={h.id} className="transition hover:bg-[#fff0f9]">
                      <td className="px-3 py-2.5 font-mono text-[11px] text-[#6b4985] whitespace-nowrap">
                        {formatUtc(h.timestamp_utc)}
                      </td>
                      <td className="px-3 py-2.5">
                        <span className="rounded border border-[#4e2d66] bg-[#ffe6f4] px-2 py-0.5 font-mono text-[11px] font-bold text-[#7d1f59]">
                          {h.command}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 max-w-[280px] truncate font-mono font-medium text-[#321942]" title={h.target}>
                        {h.target}
                      </td>
                      <td className="px-3 py-2.5 font-mono font-bold text-[#4e2d66]">{h.files_analyzed}</td>
                      <td className="px-3 py-2.5 font-mono font-bold text-[#4e2d66]">{h.findings}</td>
                      <td className="px-3 py-2.5">
                        <VerdictBadge verdict={h.verdict} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="well-recessed rounded-xl py-8 text-center text-xs font-semibold text-[#6f4d8a]">
              No investigations logged yet. Click <strong>Run Demo Case (M17 · 9 Files)</strong> above to try it out ♥
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
