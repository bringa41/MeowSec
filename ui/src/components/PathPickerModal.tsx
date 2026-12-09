import React, { useEffect, useState } from 'react';
import { Folder, FileText, ArrowUp, X, Loader2, FolderCheck, Sparkles, HardDrive, Monitor, CornerDownLeft } from 'lucide-react';
import { browseDirectory, formatBytes } from '../api/client';
import type { BrowseResponse, EngineStatus } from '../types/meowsec';

interface MeowSecDesktopApi {
  isDesktop?: boolean;
  platform?: string;
  openFileDialog?: () => Promise<string | null>;
  openFolderDialog?: () => Promise<string | null>;
}

function getDesktopApi(): MeowSecDesktopApi | undefined {
  return (window as unknown as { meowsecDesktop?: MeowSecDesktopApi }).meowsecDesktop;
}

interface PathPickerModalProps {
  open: boolean;
  mode: 'file' | 'folder';
  initialDir?: string;
  engineStatus: EngineStatus | null;
  onSelect: (selectedPath: string) => void;
  onClose: () => void;
}

export function PathPickerModal({ open, mode, initialDir, engineStatus, onSelect, onClose }: PathPickerModalProps) {
  const [listing, setListing] = useState<BrowseResponse | null>(null);
  const [addressInput, setAddressInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDir = async (dir?: string) => {
    setLoading(true);
    setError(null);
    try {
      const res = await browseDirectory(dir);
      setListing(res);
      setAddressInput(res.isDrivesView ? 'This PC (All Drives)' : res.dir);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to browse directory');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (open) {
      loadDir(initialDir || '__DRIVES__');
    }
  }, [open]);

  if (!open) return null;

  const drives = listing?.drives || [];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#2c1540]/55 p-4 backdrop-blur-xs">
      <div className="glass-panel animate-fade-up flex max-h-[86vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl">
        {/* Retro Title Bar */}
        <div className="retro-titlebar flex items-center justify-between px-4 py-2.5">
          <div className="flex items-center gap-2">
            <span className="font-pixel text-[10px] text-[#3a1652]">✿</span>
            <h3 className="font-pixel text-xs font-bold text-[#321347]">
              {mode === 'file' ? 'EXPLORER.EXE — SELECT FILE' : 'EXPLORER.EXE — SELECT FOLDER'}
            </h3>
          </div>
          <button type="button" onClick={onClose} className="retro-win-btn" aria-label="Close">
            <X className="h-3 w-3" />
          </button>
        </div>

        {/* All Disks & Presets */}
        <div className="flex flex-wrap items-center gap-1.5 border-b-2 border-[#4e2d66] bg-[#f7e9fb] px-4 py-2.5">
          {getDesktopApi()?.isDesktop && (
            <button
              type="button"
              onClick={async () => {
                const api = getDesktopApi();
                const picked =
                  mode === 'folder'
                    ? await api?.openFolderDialog?.()
                    : await api?.openFileDialog?.();
                if (picked) {
                  onSelect(picked);
                  onClose();
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border-[1.5px] border-[#4e2d66] bg-[#d0f5e5] px-2.5 py-1 text-xs font-extrabold text-[#14573a] shadow-[2px_2px_0_#4e2d66] hover:bg-[#b8f0d8]"
            >
              <FolderCheck className="h-3.5 w-3.5" />
              Windows Native Dialog
            </button>
          )}
          <button
            type="button"
            onClick={() => loadDir('__DRIVES__')}
            className={`inline-flex items-center gap-1.5 rounded-lg border-[1.5px] border-[#4e2d66] px-2.5 py-1 text-xs font-bold transition ${
              listing?.isDrivesView
                ? 'bg-[#ffcfe9] text-[#34134a] shadow-[2px_2px_0_#4e2d66]'
                : 'bg-[#fff9fd] text-[#55326e] hover:bg-[#ffe8f6]'
            }`}
          >
            <Monitor className="h-3.5 w-3.5 text-[#a82673]" />
            This PC ({drives.length})
          </button>

          {drives.map((d) => {
            const activeDrive = !listing?.isDrivesView && listing?.dir?.toUpperCase().startsWith(`${d.letter}:`);
            return (
              <button
                key={d.path}
                type="button"
                onClick={() => loadDir(d.path)}
                className={`inline-flex items-center gap-1 rounded-lg border-[1.5px] border-[#4e2d66] px-2.5 py-1 font-mono text-xs font-bold transition ${
                  activeDrive
                    ? 'bg-[#ffcfe9] text-[#34134a] shadow-[2px_2px_0_#4e2d66]'
                    : 'bg-[#fff9fd] text-[#55326e] hover:bg-[#ffe8f6]'
                }`}
              >
                <HardDrive className="h-3 w-3 text-[#7a3eb5]" />
                {d.letter}:\
              </button>
            );
          })}

          {engineStatus?.presets.demoEvidenceDir && (
            <button
              type="button"
              onClick={() => loadDir(engineStatus.presets.demoEvidenceDir!)}
              className="inline-flex items-center gap-1 rounded-lg border-[1.5px] border-[#4e2d66] bg-[#e9d8ff] px-2.5 py-1 text-xs font-bold text-[#4a2066] hover:bg-[#dfc7ff]"
            >
              <Sparkles className="h-3 w-3" />
              Demo Case
            </button>
          )}
        </div>

        {/* Editable address bar */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const val = addressInput.trim();
            if (!val || val.toLowerCase().startsWith('this pc')) loadDir('__DRIVES__');
            else loadDir(val);
          }}
          className="flex items-center gap-2 border-b-[1.5px] border-[#d3b6e6] bg-[#fff7fc] px-4 py-2.5"
        >
          <button
            type="button"
            disabled={!listing?.parent || loading}
            onClick={() => listing?.parent && loadDir(listing.parent)}
            className="inline-flex items-center gap-1 rounded-lg border-[1.5px] border-[#4e2d66] bg-[#f5e6fc] px-2.5 py-1.5 text-xs font-bold text-[#3b1b52] disabled:opacity-40 hover:bg-[#ffe3f3]"
          >
            <ArrowUp className="h-3.5 w-3.5" />
            Up
          </button>
          <div className="relative flex-1">
            <input
              type="text"
              value={addressInput}
              onChange={(e) => setAddressInput(e.target.value)}
              placeholder="Enter any drive or folder path (e.g. D:\Data)"
              className="well-recessed w-full rounded-lg py-1.5 pr-8 pl-3 font-mono text-xs font-medium text-[#321942] focus:outline-none"
            />
            <button
              type="submit"
              className="absolute top-1 right-1 rounded p-1 text-[#7d4da1] hover:bg-[#f2dbfa]"
              title="Go to path"
            >
              <CornerDownLeft className="h-3.5 w-3.5" />
            </button>
          </div>
          {mode === 'folder' && listing?.dir && !listing.isDrivesView && (
            <button
              type="button"
              onClick={() => {
                onSelect(listing.dir);
                onClose();
              }}
              className="btn-primary-glow inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-bold"
            >
              <FolderCheck className="h-3.5 w-3.5" />
              Use Folder
            </button>
          )}
        </form>

        {/* Directory / Drives content */}
        <div className="flex-1 overflow-y-auto bg-[#fffafe] p-3.5">
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-12 text-xs font-bold text-[#6e4b8a]">
              <Loader2 className="h-4 w-4 animate-spin text-[#c43a8d]" />
              Reading disk directory...
            </div>
          ) : error ? (
            <div className="rounded-xl border-2 border-[#a1224b] bg-[#ffdce8] p-3.5 text-xs font-bold text-[#781434]">{error}</div>
          ) : listing?.isDrivesView ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {drives.map((d) => {
                const used = d.totalBytes && d.freeBytes !== null ? d.totalBytes - d.freeBytes : null;
                const usedPct = d.totalBytes && used !== null ? Math.min(100, Math.round((used / d.totalBytes) * 100)) : 0;
                return (
                  <div
                    key={d.path}
                    className="well-recessed group flex flex-col justify-between gap-3 rounded-xl p-4 transition hover:bg-[#fff4fb]"
                  >
                    <button type="button" onClick={() => loadDir(d.path)} className="flex items-center gap-3 text-left">
                      <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border-2 border-[#4e2d66] bg-[#ffe2f3] text-[#a82673] shadow-[2px_2px_0_#4e2d66]">
                        <HardDrive className="h-5 w-5" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="font-display text-sm font-bold text-[#2b113d]">{d.name}</div>
                        <div className="font-mono text-[11px] font-medium text-[#6c4b87]">
                          {d.freeBytes !== null && d.totalBytes !== null
                            ? `${formatBytes(d.freeBytes)} free of ${formatBytes(d.totalBytes)}`
                            : d.path}
                        </div>
                      </div>
                    </button>
                    {d.totalBytes !== null && (
                      <div className="h-2.5 overflow-hidden rounded-full border border-[#4e2d66] bg-[#efe1f7]">
                        <div
                          style={{ width: `${usedPct}%` }}
                          className="h-full bg-gradient-to-r from-[#f48cc5] to-[#c084fc]"
                        />
                      </div>
                    )}
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => loadDir(d.path)}
                        className="text-xs font-bold text-[#a82673] hover:underline"
                      >
                        Browse {d.letter}:\ →
                      </button>
                      {mode === 'folder' && (
                        <button
                          type="button"
                          onClick={() => {
                            onSelect(d.path);
                            onClose();
                          }}
                          className="rounded-md border-[1.5px] border-[#4e2d66] bg-[#ffe3f3] px-2.5 py-1 text-[11px] font-bold text-[#4a1c63] hover:bg-[#ffd0eb]"
                        >
                          Select Drive
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="space-y-0.5">
              {listing?.items.map((item) => {
                const selectable = mode === 'file' ? !item.isDirectory : item.isDirectory;
                return (
                  <div
                    key={item.path}
                    className="group flex items-center justify-between rounded-lg px-3 py-2 text-xs transition hover:bg-[#fae8fa]"
                  >
                    <button
                      type="button"
                      onClick={() => {
                        if (item.isDirectory) loadDir(item.path);
                        else if (mode === 'file') {
                          onSelect(item.path);
                          onClose();
                        }
                      }}
                      className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
                    >
                      {item.isDirectory ? (
                        <Folder className="h-4 w-4 shrink-0 text-[#c2418f]" />
                      ) : (
                        <FileText className="h-4 w-4 shrink-0 text-[#7d5799]" />
                      )}
                      <span className="truncate font-mono font-medium text-[#321942]">{item.name}</span>
                    </button>
                    <div className="flex items-center gap-3">
                      {!item.isDirectory && (
                        <span className="font-mono text-[11px] text-[#7c5a99]">{formatBytes(item.size)}</span>
                      )}
                      {selectable && (
                        <button
                          type="button"
                          onClick={() => {
                            onSelect(item.path);
                            onClose();
                          }}
                          className="rounded-md border-[1.5px] border-[#4e2d66] bg-[#ffe3f3] px-2.5 py-0.5 text-[11px] font-bold text-[#4a1c63] hover:bg-[#ffcfe9]"
                        >
                          Select
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
              {listing && listing.items.length === 0 && (
                <div className="py-10 text-center text-xs font-medium text-[#7c5a99]">Empty directory</div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
