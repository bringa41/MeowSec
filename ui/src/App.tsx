import React, { useCallback, useEffect, useState } from 'react';
import {
  LayoutDashboard,
  FileSearch,
  FolderSearch,
  Cpu,
  Activity,
  ShieldCheck,
  History,
  Settings2,
  Menu,
  X,
  Lock,
  Sparkles,
  Search,
  ChevronRight,
  Moon,
  Sun,
  Music,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { meowMusic } from './utils/meowMusic';
import { getEngineStatus, loadSampleReport, runBatchStream, runCommand } from './api/client';
import type {
  ActiveView,
  AnalysisReport,
  CommandResponse,
  DeepDiveTab,
  DepsReport,
  EngineStatus,
  HistoryReport,
  IntegrityTab,
  VersionReport,
} from './types/meowsec';
import { MeowSecLogo } from './components/StatusBadges';
import { CommandPalette } from './components/CommandPalette';
import { DashboardView } from './views/DashboardView';
import { AnalyzeView } from './views/AnalyzeView';
import { BatchView } from './views/BatchView';
import { DeepDivesView } from './views/DeepDivesView';
import { RamView } from './views/RamView';
import { IntegrityView } from './views/IntegrityView';
import { HistoryView } from './views/HistoryView';
import { EnginesView } from './views/EnginesView';

interface NavGroup {
  heading: string;
  items: Array<{ id: ActiveView; label: string; subtitle: string; Icon: React.ElementType }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    heading: 'Operations',
    items: [
      { id: 'dashboard', label: 'Command Center', subtitle: 'overview & presets', Icon: LayoutDashboard },
      { id: 'analyze', label: 'Single File', subtitle: 'analyze dossier', Icon: FileSearch },
      { id: 'batch', label: 'Folder Triage', subtitle: 'batch sweep', Icon: FolderSearch },
    ],
  },
  {
    heading: 'Deep Analysis',
    items: [
      { id: 'deepdives', label: 'Deep Dives', subtitle: 'strings · entropy · pe · carve'.replace(/ · /g, '/'), Icon: Cpu },
      { id: 'ram', label: 'Live RAM', subtitle: 'processes & memory map', Icon: Activity },
      { id: 'integrity', label: 'Forensic Integrity', subtitle: 'manifest/custody/timeline', Icon: ShieldCheck },
    ],
  },
  {
    heading: 'System',
    items: [
      { id: 'history', label: 'History', subtitle: 'investigation log', Icon: History },
      { id: 'engines', label: 'Engines & Config', subtitle: 'deps & runtime', Icon: Settings2 },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export default function App() {
  const [activeView, setActiveView] = useState<ActiveView>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [nightMode, setNightMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem('meowsec-night-mode') === '1';
    } catch {
      return false;
    }
  });
  const [bgmEnabled, setBgmEnabled] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('meowsec-bgm-enabled');
      return saved === null ? true : saved === '1';
    } catch {
      return true;
    }
  });
  const [clickSfxEnabled, setClickSfxEnabled] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('meowsec-click-sfx');
      return saved === null ? true : saved === '1';
    } catch {
      return true;
    }
  });
  const [bgmVolume, setBgmVolume] = useState<number>(() => {
    try {
      const saved = Number(localStorage.getItem('meowsec-bgm-volume'));
      return Number.isFinite(saved) && saved >= 0 && saved <= 1 ? saved : 0.42;
    } catch {
      return 0.42;
    }
  });
  const [musicMenuOpen, setMusicMenuOpen] = useState(false);

  useEffect(() => {
    const root = document.documentElement;
    if (nightMode) root.classList.add('night-mode');
    else root.classList.remove('night-mode');
    meowMusic.setNightMode(nightMode);
    try {
      localStorage.setItem('meowsec-night-mode', nightMode ? '1' : '0');
    } catch {}
  }, [nightMode]);

  useEffect(() => {
    meowMusic.setVolume(bgmVolume);
    try {
      localStorage.setItem('meowsec-bgm-volume', String(bgmVolume));
    } catch {}
  }, [bgmVolume]);

  useEffect(() => {
    try {
      localStorage.setItem('meowsec-click-sfx', clickSfxEnabled ? '1' : '0');
    } catch {}
    if (!clickSfxEnabled) return;

    const onGlobalPointerDown = (e: PointerEvent) => {
      if (e.button !== 0) return;
      const target = e.target as HTMLElement | null;
      const interactive = Boolean(
        target?.closest('button, a, input, select, textarea, label, [role="button"], tr.cursor-pointer'),
      );
      meowMusic.playClick(interactive);
    };

    window.addEventListener('pointerdown', onGlobalPointerDown, { capture: true, passive: true });
    return () => window.removeEventListener('pointerdown', onGlobalPointerDown, { capture: true });
  }, [clickSfxEnabled]);

  useEffect(() => {
    try {
      localStorage.setItem('meowsec-bgm-enabled', bgmEnabled ? '1' : '0');
    } catch {}

    if (!bgmEnabled) {
      meowMusic.stop();
      return;
    }

    let cancelled = false;
    const unlockEvents = ['pointerdown', 'keydown'] as const;
    const removeUnlock = () => {
      for (const ev of unlockEvents) window.removeEventListener(ev, onFirstGesture);
    };
    const onFirstGesture = () => {
      if (cancelled || !bgmEnabled) return;
      meowMusic.start({ playChime: true }).then((ok) => {
        if (ok) removeUnlock();
      });
    };

    meowMusic.setVolume(bgmVolume);
    meowMusic.setNightMode(nightMode);
    meowMusic.start({ playChime: true }).then((started) => {
      if (!started && !cancelled) {
        for (const ev of unlockEvents) window.addEventListener(ev, onFirstGesture, { passive: true });
      }
    });

    return () => {
      cancelled = true;
      removeUnlock();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bgmEnabled]);

  useEffect(() => {
    return () => {
      meowMusic.stop();
    };
  }, []);

  const [engineStatus, setEngineStatus] = useState<EngineStatus | null>(null);
  const [depsRes, setDepsRes] = useState<CommandResponse<DepsReport> | null>(null);
  const [versionRes, setVersionRes] = useState<CommandResponse<VersionReport> | null>(null);
  const [historyRes, setHistoryRes] = useState<CommandResponse<HistoryReport> | null>(null);

  const [analyzePath, setAnalyzePath] = useState('');
  const [analyzeRes, setAnalyzeRes] = useState<CommandResponse<AnalysisReport> | null>(null);

  const [batchPath, setBatchPath] = useState('');
  const [batchRes, setBatchRes] = useState<CommandResponse<AnalysisReport> | null>(null);

  const [deepDiveTab, setDeepDiveTab] = useState<DeepDiveTab>('strings');
  const [deepDivePath, setDeepDivePath] = useState('');

  const [integrityTab, setIntegrityTab] = useState<IntegrityTab>('manifest');
  const [integrityPath, setIntegrityPath] = useState('');

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const refreshHistory = useCallback(async (opts?: { clear?: boolean; recover?: boolean }) => {
    try {
      const res = await runCommand<HistoryReport>('history', { limit: 50, ...opts });
      setHistoryRes(res);
    } catch {}
  }, []);

  const refreshSystem = useCallback(async (st?: EngineStatus) => {
    try {
      const status = st || (await getEngineStatus());
      setEngineStatus(status);
      if (status.presets.demoEvidenceDir) {
        setBatchPath((prev) => prev || status.presets.demoEvidenceDir!);
        setAnalyzePath((prev) => prev || `${status.presets.demoEvidenceDir}\\receipt_scan.jpg`);
        setDeepDivePath((prev) => prev || `${status.presets.demoEvidenceDir}\\memory_slice.bin`);
        setIntegrityPath((prev) => prev || `${status.presets.demoEvidenceDir}\\readme_intake.txt`);
      }
      const [deps, ver] = await Promise.all([
        runCommand<DepsReport>('deps'),
        runCommand<VersionReport>('version'),
      ]);
      setDepsRes(deps);
      setVersionRes(ver);
    } catch {}
  }, []);

  useEffect(() => {
    refreshSystem();
    refreshHistory();
  }, [refreshSystem, refreshHistory]);

  const handleQuickAnalyzePath = async (filePath: string) => {
    setAnalyzePath(filePath);
    setActiveView('analyze');
    setMobileMenuOpen(false);
    try {
      const res = await runCommand<AnalysisReport>('analyze', { path: filePath });
      setAnalyzeRes(res);
      refreshHistory();
    } catch {}
  };

  const handleRunDemoBatch = async () => {
    const dir = engineStatus?.presets.demoEvidenceDir;
    if (!dir) return;
    setBatchPath(dir);
    setActiveView('batch');
    setMobileMenuOpen(false);
    try {
      const res = await runBatchStream<AnalysisReport>({ path: dir, maxFiles: 500, recursive: true }, () => {});
      setBatchRes(res);
      refreshHistory();
    } catch {}
  };

  const handleLaunchDeepDive = (tab: DeepDiveTab, filePath: string) => {
    setDeepDiveTab(tab);
    setDeepDivePath(filePath);
    setActiveView('deepdives');
    setMobileMenuOpen(false);
  };

  const handleLaunchIntegrity = (tab: IntegrityTab, filePath: string) => {
    setIntegrityTab(tab);
    setIntegrityPath(filePath);
    setActiveView('integrity');
    setMobileMenuOpen(false);
  };

  const handleLoadSampleReport = async (kind: 'analyze' | 'batch') => {
    try {
      const res = await loadSampleReport<AnalysisReport>(kind);
      if (kind === 'analyze') {
        setAnalyzeRes(res);
        setActiveView('analyze');
      } else {
        setBatchRes(res);
        setActiveView('batch');
      }
    } catch {}
  };

  const handleReopenTarget = (command: string, target: string) => {
    if (command === 'batch') {
      setBatchPath(target);
      setActiveView('batch');
    } else {
      handleQuickAnalyzePath(target);
    }
  };

  const currentNav = ALL_NAV_ITEMS.find((n) => n.id === activeView) || ALL_NAV_ITEMS[0];
  const depsList = depsRes?.data?.dependencies || [];
  const activeDepsCount = depsList.filter((d) => d.available).length;

  const SidebarContent = (
    <div className="flex h-full flex-col bg-[#fdf4fb] text-[#351a48]">
      {/* Cute Retro 98 Header Strip */}
      <div className="retro-titlebar flex items-center justify-between px-4 py-3">
        <button
          type="button"
          onClick={() => {
            setActiveView('dashboard');
            setMobileMenuOpen(false);
          }}
          className="group flex items-center gap-2.5 text-left"
        >
          <MeowSecLogo className="h-10 w-10 shrink-0 transition-transform duration-200 group-hover:-rotate-3 group-hover:scale-105" />
          <div>
            <div className="flex items-center gap-1.5">
              <span className="font-pixel text-sm font-bold text-[#321347]">MeowSec</span>
              <span className="rounded border border-[#4e2d66] bg-[#fff7fc] px-1.5 py-0.5 font-pixel text-[8px] font-bold text-[#942b70]">
                98
              </span>
            </div>
            <div className="text-[11px] font-bold text-[#5a2e78]">Cozy Forensics OS ♥</div>
          </div>
        </button>
        <div className="lg:hidden">
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="retro-win-btn"
            aria-label="Close navigation menu"
          >
            <X className="h-3 w-3" />
          </button>
        </div>
      </div>

      {/* Grouped Navigation */}
      <nav className="flex-1 space-y-4 overflow-y-auto px-3 py-4">
        {NAV_GROUPS.map((group) => (
          <div key={group.heading} className="space-y-1.5">
            <div className="px-2.5 font-pixel text-[9px] font-bold uppercase tracking-wider text-[#8a5ba8]">
              ✦ {group.heading}
            </div>
            {group.items.map(({ id, label, subtitle, Icon }) => {
              const active = activeView === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    setActiveView(id);
                    setMobileMenuOpen(false);
                  }}
                  className={`group flex w-full items-center gap-2.5 rounded-xl border-2 px-3 py-2 text-left transition-all ${
                    active
                      ? 'border-[#4e2d66] bg-gradient-to-r from-[#ffd6ec] to-[#ead9ff] text-[#2e1242] shadow-[inset_1.5px_1.5px_0_#ffffff,3px_3px_0_#4e2d66]'
                      : 'border-transparent bg-transparent text-[#55326e] hover:border-[#b78fd4] hover:bg-[#f7e7f9]'
                  }`}
                >
                  <div
                    className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border-[1.5px] ${
                      active
                        ? 'border-[#4e2d66] bg-[#fff8fc] text-[#b83280]'
                        : 'border-[#c7a7de] bg-[#fff9fd] text-[#7a4f9c] group-hover:border-[#4e2d66]'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-bold leading-tight">{label}</div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-[#7a5496]">{subtitle}</div>
                  </div>
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      {/* Retro Status Footer */}
      <div className="border-t-2 border-[#4e2d66] bg-[#f5e5f8] p-3.5 space-y-2.5">
        {engineStatus?.presets.demoEvidenceDir && (
          <button
            type="button"
            onClick={handleRunDemoBatch}
            className="btn-primary-glow flex w-full items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-xs font-bold"
          >
            <Sparkles className="h-3.5 w-3.5" />
            Run Demo Case (M17)
          </button>
        )}
        <button
          type="button"
          onClick={() => {
            setActiveView('engines');
            setMobileMenuOpen(false);
          }}
          className="well-recessed w-full rounded-xl px-3 py-2 text-left text-[11px] transition hover:bg-[#fff6fc]"
        >
          <div className="flex items-center justify-between">
            <span className="font-semibold text-[#6b4785]">Engine Mode</span>
            <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-bold text-[#8c2769]">
              <span
                className={`h-2 w-2 rounded-full border border-[#4e2d66] ${
                  engineStatus?.mode === 'native' ? 'bg-[#6ee7b7]' : 'bg-[#ffd36e]'
                }`}
              />
              {engineStatus?.mode === 'native' ? 'Native CLI' : 'JS Bridge'}
            </span>
          </div>
          <div className="mt-1 flex items-center justify-between text-[#6b4785]">
            <span className="font-semibold">Ready Engines</span>
            <span className="font-mono text-[10px] font-bold text-[#4e2d66]">
              {activeDepsCount}/{depsList.length || 9} online ♥
            </span>
          </div>
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#f3e6f8] text-[#321942]">
      {/* Desktop Sidebar */}
      <aside className="hidden w-[270px] shrink-0 border-r-2 border-[#4e2d66] shadow-[3px_0_0_rgba(78,45,102,0.18)] lg:block">
        <div className="sticky top-0 h-screen">{SidebarContent}</div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="w-72 max-w-[85vw] border-r-2 border-[#4e2d66] shadow-2xl">{SidebarContent}</div>
          <div className="flex-1 bg-[#2b143d]/45 backdrop-blur-xs" onClick={() => setMobileMenuOpen(false)} />
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col forensic-canvas">
        {/* Vintage Pastel Top Taskbar */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b-2 border-[#4e2d66] bg-[#fff7fc]/95 px-4 py-2.5 shadow-[0_3px_0_rgba(78,45,102,0.16)] backdrop-blur-sm sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg border-2 border-[#4e2d66] bg-[#ffe6f4] p-1.5 text-[#3b1b52] shadow-[2px_2px_0_#4e2d66] lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex min-w-0 items-center gap-1.5 text-xs">
              <span className="hidden font-pixel text-[10px] font-bold text-[#9c4282] sm:inline">MeowSec 98</span>
              <ChevronRight className="hidden h-3.5 w-3.5 text-[#8a65a6] sm:inline" />
              <span className="font-display truncate text-sm font-bold text-[#2e1242] sm:text-base">
                {currentNav.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Command Palette trigger */}
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="well-recessed hidden items-center gap-2.5 rounded-lg px-3 py-1.5 text-xs font-semibold text-[#64427d] transition hover:bg-[#fff7fc] md:inline-flex"
            >
              <Search className="h-3.5 w-3.5 text-[#b53f8a]" />
              <span>Quick jump...</span>
              <kbd className="rounded border border-[#4e2d66] bg-[#ffe6f4] px-1.5 py-0.5 font-pixel text-[8px] text-[#3a1652]">
                Ctrl K
              </kbd>
            </button>

            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="rounded-lg border-2 border-[#4e2d66] bg-[#ffe6f4] p-1.5 text-[#3b1b52] md:hidden"
              aria-label="Open quick command palette"
            >
              <Search className="h-4 w-4" />
            </button>

            <span className="hidden items-center gap-1.5 rounded-full border-[1.5px] border-[#27855c] bg-[#d2f7e6] px-2.5 py-1 font-mono text-[11px] font-bold text-[#14573a] sm:inline-flex">
              <Lock className="h-3 w-3" />
              Read-Only
            </span>

            {/* Retro 98 Musicbox BGM & Click SFX Control */}
            <div className="relative">
              <div className="inline-flex overflow-hidden rounded-lg border-[1.5px] border-[#4e2d66] bg-[#ffe6f4] shadow-[2px_2px_0_rgba(78,45,102,0.3)]">
                <button
                  type="button"
                  onClick={() => setBgmEnabled((v) => !v)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 font-pixel text-[10px] font-bold text-[#3b1b52] transition hover:bg-[#ffd6ec]"
                  title={bgmEnabled ? 'Mute MeowSec 98 Music' : 'Play MeowSec 98 Music'}
                  aria-label="Toggle app music"
                >
                  {bgmEnabled ? (
                    <Volume2 className="h-3.5 w-3.5 text-[#c93888]" />
                  ) : (
                    <VolumeX className="h-3.5 w-3.5 text-[#8a65a6]" />
                  )}
                  <span className="hidden sm:inline">{bgmEnabled ? 'BGM' : 'Muted'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setMusicMenuOpen((v) => !v)}
                  className="border-l border-[#4e2d66] px-1.5 py-1 text-[#7d2fa8] transition hover:bg-[#ffd6ec]"
                  title="Music, Click SFX & Startup Chime"
                  aria-label="Audio settings"
                >
                  <Music className="h-3 w-3" />
                </button>
              </div>

              {musicMenuOpen && (
                <div className="glass-panel absolute right-0 z-50 mt-2 w-60 rounded-xl p-3 text-xs">
                  <div className="mb-2 flex items-center justify-between">
                    <span className="font-pixel text-[9px] font-bold text-[#321347]">♪ MEOWSEC 98 AUDIO</span>
                    <button
                      type="button"
                      onClick={() => setMusicMenuOpen(false)}
                      className="retro-win-btn"
                      aria-label="Close audio panel"
                    >
                      <X className="h-2.5 w-2.5" />
                    </button>
                  </div>
                  <div className="space-y-2.5">
                    <label className="flex cursor-pointer items-center justify-between rounded-lg border border-[#c8a9de] bg-[#fff7fc] px-2.5 py-1.5 font-semibold text-[#3b1b52]">
                      <span>Background Music</span>
                      <input
                        type="checkbox"
                        checked={bgmEnabled}
                        onChange={(e) => setBgmEnabled(e.target.checked)}
                        className="accent-[#d9469b]"
                      />
                    </label>
                    <label className="flex cursor-pointer items-center justify-between rounded-lg border border-[#c8a9de] bg-[#fff7fc] px-2.5 py-1.5 font-semibold text-[#3b1b52]">
                      <span>Click Sound Effects</span>
                      <input
                        type="checkbox"
                        checked={clickSfxEnabled}
                        onChange={(e) => setClickSfxEnabled(e.target.checked)}
                        className="accent-[#d9469b]"
                      />
                    </label>
                    <label className="block space-y-1">
                      <div className="flex items-center justify-between font-mono text-[10px] font-bold text-[#6c4b87]">
                        <span>Volume</span>
                        <span>{Math.round(bgmVolume * 100)}%</span>
                      </div>
                      <input
                        type="range"
                        min={0}
                        max={100}
                        value={Math.round(bgmVolume * 100)}
                        onChange={(e) => {
                          const next = Number(e.target.value) / 100;
                          setBgmVolume(next);
                          if (!bgmEnabled && next > 0) setBgmEnabled(true);
                        }}
                        className="w-full accent-[#d9469b]"
                      />
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        meowMusic.playStartupChime();
                      }}
                      className="w-full rounded-lg border-[1.5px] border-[#4e2d66] bg-[#f4e4fc] px-2.5 py-1.5 font-pixel text-[9px] font-bold text-[#4a2666] hover:bg-[#ffe3f3]"
                    >
                      ✦ Replay Startup Chime
                    </button>
                  </div>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => setNightMode((v) => !v)}
              className="retro-night-toggle inline-flex items-center gap-1.5 rounded-lg border-[1.5px] border-[#4e2d66] bg-[#ffe6f4] px-2.5 py-1 font-pixel text-[10px] font-bold text-[#3b1b52] shadow-[2px_2px_0_rgba(78,45,102,0.3)] transition hover:bg-[#ffd6ec]"
              title={nightMode ? 'Switch to Pastel Day Mode' : 'Switch to Starlight Night Mode'}
              aria-label="Toggle night mode"
            >
              {nightMode ? <Sun className="h-3.5 w-3.5 text-[#ffd97d]" /> : <Moon className="h-3.5 w-3.5 text-[#7d2fa8]" />}
              <span className="hidden sm:inline">{nightMode ? 'Day' : 'Night'}</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveView('engines')}
              className="rounded-lg border-[1.5px] border-[#4e2d66] bg-[#f4e4fc] px-2.5 py-1 font-mono text-[11px] font-bold text-[#4a2666] shadow-[2px_2px_0_rgba(78,45,102,0.28)] transition hover:bg-[#ffe3f3]"
            >
              {engineStatus?.mode === 'native' ? 'Native CLI' : 'Bridge Fallback'}
            </button>
          </div>
        </header>

        {/* Active View Container */}
        <main key={activeView} className="animate-fade-up mx-auto w-full max-w-[1360px] flex-1 px-4 py-6 sm:px-7">
          {activeView === 'dashboard' && (
            <DashboardView
              engineStatus={engineStatus}
              dependencies={depsList}
              recentHistory={historyRes?.data?.entries || []}
              onNavigate={setActiveView}
              onRunDemoBatch={handleRunDemoBatch}
              onQuickAnalyzePath={handleQuickAnalyzePath}
              onLaunchDeepDive={handleLaunchDeepDive}
              onLoadSampleReport={handleLoadSampleReport}
              onOpenPalette={() => setPaletteOpen(true)}
            />
          )}

          {activeView === 'analyze' && (
            <AnalyzeView
              engineStatus={engineStatus}
              targetPath={analyzePath}
              onTargetPathChange={setAnalyzePath}
              response={analyzeRes}
              onResponse={setAnalyzeRes}
              onLaunchDeepDive={handleLaunchDeepDive}
              onLaunchIntegrity={handleLaunchIntegrity}
              onHistoryMutated={() => refreshHistory()}
            />
          )}

          {activeView === 'batch' && (
            <BatchView
              engineStatus={engineStatus}
              folderPath={batchPath}
              onFolderPathChange={setBatchPath}
              response={batchRes}
              onResponse={setBatchRes}
              onLaunchDeepDive={handleLaunchDeepDive}
              onLaunchIntegrity={handleLaunchIntegrity}
              onHistoryMutated={() => refreshHistory()}
            />
          )}

          {activeView === 'deepdives' && (
            <DeepDivesView
              engineStatus={engineStatus}
              activeTab={deepDiveTab}
              onTabChange={setDeepDiveTab}
              targetPath={deepDivePath}
              onTargetPathChange={setDeepDivePath}
            />
          )}

          {activeView === 'ram' && <RamView />}

          {activeView === 'integrity' && (
            <IntegrityView
              engineStatus={engineStatus}
              activeTab={integrityTab}
              onTabChange={setIntegrityTab}
              targetPath={integrityPath}
              onTargetPathChange={setIntegrityPath}
            />
          )}

          {activeView === 'history' && (
            <HistoryView
              historyResponse={historyRes}
              onRefresh={refreshHistory}
              onReopenTarget={handleReopenTarget}
            />
          )}

          {activeView === 'engines' && (
            <EnginesView
              engineStatus={engineStatus}
              depsResponse={depsRes}
              versionResponse={versionRes}
              onStatusUpdated={refreshSystem}
            />
          )}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        engineStatus={engineStatus}
        onNavigate={setActiveView}
        onRunDemoBatch={handleRunDemoBatch}
        onQuickAnalyzePath={handleQuickAnalyzePath}
        onLaunchDeepDive={handleLaunchDeepDive}
        onLaunchIntegrity={handleLaunchIntegrity}
      />
    </div>
  );
}
