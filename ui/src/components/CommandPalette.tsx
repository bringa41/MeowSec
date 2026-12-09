import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Search,
  Sparkles,
  FileSearch,
  FolderSearch,
  Cpu,
  ShieldCheck,
  History,
  Settings2,
  LayoutDashboard,
  CornerDownLeft,
  X,
  FileCode2,
  Activity,
  Scissors,
  Clock,
} from 'lucide-react';
import type { ActiveView, DeepDiveTab, EngineStatus, IntegrityTab } from '../types/meowsec';

interface PaletteAction {
  id: string;
  group: 'Quick Actions' | 'Navigation' | 'Demo Artifacts (M17)';
  title: string;
  subtitle: string;
  badge?: string;
  Icon: React.ElementType;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  engineStatus: EngineStatus | null;
  onNavigate: (view: ActiveView) => void;
  onRunDemoBatch: () => void;
  onQuickAnalyzePath: (path: string) => void;
  onLaunchDeepDive: (tab: DeepDiveTab, path: string) => void;
  onLaunchIntegrity: (tab: IntegrityTab, path: string) => void;
}

export function CommandPalette({
  open,
  onClose,
  engineStatus,
  onNavigate,
  onRunDemoBatch,
  onQuickAnalyzePath,
  onLaunchDeepDive,
  onLaunchIntegrity,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const actions = useMemo<PaletteAction[]>(() => {
    const demoDir = engineStatus?.presets.demoEvidenceDir;
    const list: PaletteAction[] = [];

    if (demoDir) {
      list.push({
        id: 'demo-batch',
        group: 'Quick Actions',
        title: 'Run Demo Case M17 Folder Triage',
        subtitle: 'Batch sweep all 9 synthetic forensic fixtures',
        badge: 'batch',
        Icon: Sparkles,
        run: onRunDemoBatch,
      });
    }

    list.push(
      {
        id: 'nav-dashboard',
        group: 'Navigation',
        title: 'Command Center',
        subtitle: 'Forensic overview, telemetry gauge, and presets',
        Icon: LayoutDashboard,
        run: () => onNavigate('dashboard'),
      },
      {
        id: 'nav-analyze',
        group: 'Navigation',
        title: 'Single File Dossier',
        subtitle: 'Identify content, hashes, metadata, and indicators',
        badge: 'analyze',
        Icon: FileSearch,
        run: () => onNavigate('analyze'),
      },
      {
        id: 'nav-batch',
        group: 'Navigation',
        title: 'Folder Triage',
        subtitle: 'Recursive folder sweep with duplicate detection',
        badge: 'batch',
        Icon: FolderSearch,
        run: () => onNavigate('batch'),
      },
      {
        id: 'nav-deepdives',
        group: 'Navigation',
        title: 'Single-File Deep Dives',
        subtitle: 'Strings, Shannon entropy, PE headers, and file carving',
        badge: 'deep-dive',
        Icon: Cpu,
        run: () => onNavigate('deepdives'),
      },
      {
        id: 'nav-ram',
        group: 'Navigation',
        title: 'Live RAM Inspector',
        subtitle: 'Read-only live physical RAM, running processes, and loaded DLLs',
        badge: 'ram',
        Icon: Activity,
        run: () => onNavigate('ram'),
      },
      {
        id: 'nav-integrity',
        group: 'Navigation',
        title: 'Forensic Integrity',
        subtitle: 'Evidence manifests, hash-chained custody, and MACB timeline',
        badge: 'integrity',
        Icon: ShieldCheck,
        run: () => onNavigate('integrity'),
      },
      {
        id: 'nav-history',
        group: 'Navigation',
        title: 'Investigation History',
        subtitle: 'Review and reopen past triage runs',
        badge: 'history',
        Icon: History,
        run: () => onNavigate('history'),
      },
      {
        id: 'nav-engines',
        group: 'Navigation',
        title: 'Engines & Runtime Config',
        subtitle: 'Inspect all 9 engines and configure meowsec.exe path',
        badge: 'deps',
        Icon: Settings2,
        run: () => onNavigate('engines'),
      },
    );

    if (demoDir) {
      list.push(
        {
          id: 'art-receipt',
          group: 'Demo Artifacts (M17)',
          title: 'receipt_scan.jpg',
          subtitle: 'PNG masquerading as .jpg (MS-EXT-001)',
          badge: 'analyze',
          Icon: FileSearch,
          run: () => onQuickAnalyzePath(`${demoDir}\\receipt_scan.jpg`),
        },
        {
          id: 'art-zip',
          group: 'Demo Artifacts (M17)',
          title: 'case_bundle.zip',
          subtitle: 'Archive with ../escape_demo.txt traversal indicator',
          badge: 'analyze',
          Icon: FileSearch,
          run: () => onQuickAnalyzePath(`${demoDir}\\case_bundle.zip`),
        },
        {
          id: 'art-slice-strings',
          group: 'Demo Artifacts (M17)',
          title: 'memory_slice.bin — Extract Strings',
          subtitle: 'ASCII & UTF-16LE tokens inside memory slice',
          badge: 'strings',
          Icon: FileCode2,
          run: () => onLaunchDeepDive('strings', `${demoDir}\\memory_slice.bin`),
        },
        {
          id: 'art-slice-entropy',
          group: 'Demo Artifacts (M17)',
          title: 'memory_slice.bin — Shannon Entropy',
          subtitle: 'Block-level randomness profile & 32-bin histogram',
          badge: 'entropy',
          Icon: Activity,
          run: () => onLaunchDeepDive('entropy', `${demoDir}\\memory_slice.bin`),
        },
        {
          id: 'art-slice-carve',
          group: 'Demo Artifacts (M17)',
          title: 'memory_slice.bin — Carve Embedded Files',
          subtitle: 'Scan-only recovery of PNG, ZIP, and PDF candidates',
          badge: 'carve',
          Icon: Scissors,
          run: () => onLaunchDeepDive('carve', `${demoDir}\\memory_slice.bin`),
        },
        {
          id: 'art-pe',
          group: 'Demo Artifacts (M17)',
          title: 'utility_stub.bin — Static PE Structure',
          subtitle: 'PE32 COFF/Optional headers and .text section',
          badge: 'pe',
          Icon: Cpu,
          run: () => onLaunchDeepDive('pe', `${demoDir}\\utility_stub.bin`),
        },
        {
          id: 'art-tl',
          group: 'Demo Artifacts (M17)',
          title: 'readme_intake.txt — MACB Timeline',
          subtitle: 'NTFS Modified, Accessed, Change, and Birth timestamps',
          badge: 'timeline',
          Icon: Clock,
          run: () => onLaunchIntegrity('timeline', `${demoDir}\\readme_intake.txt`),
        },
      );
    }

    return list;
  }, [engineStatus, onNavigate, onRunDemoBatch, onQuickAnalyzePath, onLaunchDeepDive, onLaunchIntegrity]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) =>
        a.title.toLowerCase().includes(q) ||
        a.subtitle.toLowerCase().includes(q) ||
        (a.badge && a.badge.toLowerCase().includes(q)) ||
        a.group.toLowerCase().includes(q),
    );
  }, [actions, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIdx(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  useEffect(() => {
    setSelectedIdx(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setSelectedIdx((i) => Math.min(filtered.length - 1, i + 1));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setSelectedIdx((i) => Math.max(0, i - 1));
      } else if (e.key === 'Enter' && filtered[selectedIdx]) {
        e.preventDefault();
        filtered[selectedIdx].run();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, filtered, selectedIdx, onClose]);

  if (!open) return null;

  const groups = ['Quick Actions', 'Navigation', 'Demo Artifacts (M17)'] as const;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-[#2c1540]/55 px-4 pt-[12vh] backdrop-blur-md"
      onClick={onClose}
    >
      <div
        className="glass-panel animate-fade-up flex max-h-[70vh] w-full max-w-xl flex-col overflow-hidden rounded-2xl border border-pink-500/25 shadow-[0_24px_80px_-20px_rgba(0,0,0,0.95)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-[#c8a9de]/90 px-4 py-3.5">
          <Search className="h-4 w-4 shrink-0 text-[#b83280]" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to view, run demo case, or inspect an artifact..."
            className="flex-1 bg-transparent text-sm text-[#2f1542] placeholder-[#9676ad] focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-[#6c4b87] hover:bg-[#f4e4fc] hover:text-[#2f1542]"
            aria-label="Close command palette"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-2">
          {filtered.length === 0 ? (
            <div className="py-12 text-center text-xs text-[#7c5a99]">No matching commands or artifacts.</div>
          ) : (
            groups.map((grp) => {
              const items = filtered.filter((a) => a.group === grp);
              if (items.length === 0) return null;
              return (
                <div key={grp} className="mb-2 last:mb-0">
                  <div className="px-3 py-1.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-[#7c5a99]">
                    {grp}
                  </div>
                  <div className="space-y-0.5">
                    {items.map((item) => {
                      const idx = filtered.indexOf(item);
                      const active = idx === selectedIdx;
                      const Icon = item.Icon;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onMouseEnter={() => setSelectedIdx(idx)}
                          onClick={() => {
                            item.run();
                            onClose();
                          }}
                          className={`flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left transition ${
                            active
                              ? 'bg-[#ffd8ee] text-[#2b113d] border border-pink-500/30'
                              : 'border border-transparent text-[#52326b] hover:bg-[#f4e4fc]/50'
                          }`}
                        >
                          <div className="flex min-w-0 items-center gap-3">
                            <div
                              className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${
                                active
                                  ? 'border-pink-400/40 bg-[#ffd8ee] text-[#a82673]'
                                  : 'border-[#c8a9de] bg-[#fffafe] text-[#6c4b87]'
                              }`}
                            >
                              <Icon className="h-4 w-4" />
                            </div>
                            <div className="min-w-0">
                              <div className="truncate text-xs font-semibold">{item.title}</div>
                              <div className="truncate text-[11px] text-[#6c4b87]">{item.subtitle}</div>
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-2">
                            {item.badge && (
                              <span className="rounded-md bg-[#f4e4fc]/90 px-2 py-0.5 font-mono text-[10px] text-[#a82673]">
                                {item.badge}
                              </span>
                            )}
                            {active && <CornerDownLeft className="h-3.5 w-3.5 text-[#b83280]" />}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#c8a9de]/80 bg-[#f3e3f9] px-4 py-2 text-[11px] text-[#7c5a99]">
          <div className="flex items-center gap-3 font-mono">
            <span>↑↓ navigate</span>
            <span>↵ run</span>
            <span>esc close</span>
          </div>
          <span className="font-mono text-[#b83280]/80">MeowSec Quick Jump</span>
        </div>
      </div>
    </div>
  );
}
