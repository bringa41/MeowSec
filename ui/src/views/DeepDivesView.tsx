import React, { useMemo, useState } from 'react';
import {
  FileCode2,
  Activity,
  Cpu,
  Scissors,
  FolderOpen,
  Play,
  Loader2,
  AlertCircle,
  Search,
  Download,
  AlertTriangle,
  CheckCircle2,
  Info,
  LayoutGrid,
  List,
  Copy,
  Check,
  X,
} from 'lucide-react';
import { formatBytes, formatHex, runCommand } from '../api/client';
import type {
  CarveReport,
  CommandResponse,
  DeepDiveTab,
  EngineStatus,
  EntropyReport,
  PeReport,
  StringsReport,
} from '../types/meowsec';
import { CommandAuditBar } from '../components/CommandDrawer';
import { EntropyChart } from '../components/EntropyChart';
import { PathPickerModal } from '../components/PathPickerModal';
import { CopyableCode, ForensicDisclaimerBanner, RetroWindowBar, StatusPill } from '../components/StatusBadges';

function HighlightMatch({ text, query }: { text: string; query: string }) {
  const q = query.trim();
  if (!q) return <>{text}</>;
  const lower = text.toLowerCase();
  const qLower = q.toLowerCase();
  const parts: React.ReactNode[] = [];
  let cursor = 0;
  let idx = lower.indexOf(qLower, cursor);
  let key = 0;
  while (idx !== -1) {
    if (idx > cursor) parts.push(text.slice(cursor, idx));
    parts.push(
      <mark
        key={key++}
        className="rounded bg-[#ff9fd3] px-0.5 font-extrabold text-[#2b0e40]"
      >
        {text.slice(idx, idx + q.length)}
      </mark>,
    );
    cursor = idx + q.length;
    idx = lower.indexOf(qLower, cursor);
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return <>{parts}</>;
}

interface DeepDivesViewProps {
  engineStatus: EngineStatus | null;
  activeTab: DeepDiveTab;
  onTabChange: (tab: DeepDiveTab) => void;
  targetPath: string;
  onTargetPathChange: (p: string) => void;
}

const ALL_CARVE_FORMATS = ['jpeg', 'png', 'pdf', 'zip', 'gif', 'bmp'];

export function DeepDivesView({
  engineStatus,
  activeTab,
  onTabChange,
  targetPath,
  onTargetPathChange,
}: DeepDivesViewProps) {
  const [pickerOpen, setPickerOpen] = useState(false);
  const [exportDirPickerOpen, setExportDirPickerOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Strings state
  const [minLength, setMinLength] = useState(4);
  const [maxStrings, setMaxStrings] = useState(2000);
  const [stringSearch, setStringSearch] = useState('');
  const [encodingFilter, setEncodingFilter] = useState('all');
  const [stringLayout, setStringLayout] = useState<'blocks' | 'table'>('blocks');
  const [stringSort, setStringSort] = useState<'offset' | 'longest' | 'shortest'>('offset');
  const [stringVisibleCount, setStringVisibleCount] = useState(100);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [stringsRes, setStringsRes] = useState<CommandResponse<StringsReport> | null>(null);

  // Entropy state
  const [blockSize, setBlockSize] = useState(4096);
  const [entropyBlockFilter, setEntropyBlockFilter] = useState<'all' | 'high' | 'medium' | 'low'>('all');
  const [entropyBlockSearch, setEntropyBlockSearch] = useState('');
  const [entropyBlockSort, setEntropyBlockSort] = useState<'offset' | 'highest'>('offset');
  const [entropyRes, setEntropyRes] = useState<CommandResponse<EntropyReport> | null>(null);

  // PE state
  const [peRes, setPeRes] = useState<CommandResponse<PeReport> | null>(null);

  // Carve state
  const [carveFormats, setCarveFormats] = useState<string[]>([...ALL_CARVE_FORMATS]);
  const [carveRes, setCarveRes] = useState<CommandResponse<CarveReport> | null>(null);
  const [exportDir, setExportDir] = useState(
    engineStatus?.caseDir ? `${engineStatus.caseDir}\\carved` : '',
  );
  const [showExportPanel, setShowExportPanel] = useState(false);

  const runActive = async (overrideTab?: DeepDiveTab, overridePath?: string) => {
    const tab = overrideTab ?? activeTab;
    const p = (overridePath ?? targetPath).trim();
    if (!p) {
      setError('Select or enter a target file path first.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      if (tab === 'strings') {
        const res = await runCommand<StringsReport>('strings', { path: p, minLength, maxStrings });
        setStringsRes(res);
        if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
      } else if (tab === 'entropy') {
        const res = await runCommand<EntropyReport>('entropy', { path: p, blockSize });
        setEntropyRes(res);
        if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
      } else if (tab === 'pe') {
        const res = await runCommand<PeReport>('pe', { path: p });
        setPeRes(res);
        if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
      } else if (tab === 'carve') {
        const res = await runCommand<CarveReport>('carve', { path: p, formats: carveFormats });
        setCarveRes(res);
        if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Deep dive failed');
    } finally {
      setLoading(false);
    }
  };

  const runCarveExport = async (exportAll: boolean, exportIds: string[] = []) => {
    const p = targetPath.trim();
    const out = exportDir.trim();
    if (!p || !out) {
      setError('Both target evidence path and an explicit destination --output-dir are required to export carved files.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await runCommand<CarveReport>('carve', {
        path: p,
        formats: carveFormats,
        exportAll,
        exportIds,
        outputDir: out,
      });
      setCarveRes(res);
      if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Carve export failed');
    } finally {
      setLoading(false);
    }
  };

  const filteredStrings = useMemo(() => {
    const list = stringsRes?.data?.strings || [];
    const q = stringSearch.trim().toLowerCase();
    const filtered = list.filter((s) => {
      if (encodingFilter !== 'all' && s.encoding !== encodingFilter) return false;
      if (q && !s.text.toLowerCase().includes(q) && !formatHex(s.offset, 6).toLowerCase().includes(q)) return false;
      return true;
    });
    if (stringSort === 'longest') return [...filtered].sort((a, b) => b.char_length - a.char_length);
    if (stringSort === 'shortest') return [...filtered].sort((a, b) => a.char_length - b.char_length);
    return filtered;
  }, [stringsRes, encodingFilter, stringSearch, stringSort]);

  const entropyBlockCounts = useMemo(() => {
    const blocks = entropyRes?.data?.blocks || [];
    let high = 0;
    let medium = 0;
    let low = 0;
    for (const b of blocks) {
      if (b.entropy >= 7.5) high++;
      else if (b.entropy <= 1.0) low++;
      else medium++;
    }
    return { all: blocks.length, high, medium, low };
  }, [entropyRes]);

  const filteredEntropyBlocks = useMemo(() => {
    const blocks = (entropyRes?.data?.blocks || []).map((b, idx) => ({ ...b, index: idx }));
    const q = entropyBlockSearch.trim().toLowerCase();
    const filtered = blocks.filter((b) => {
      if (entropyBlockFilter === 'high' && b.entropy < 7.5) return false;
      if (entropyBlockFilter === 'low' && b.entropy > 1.0) return false;
      if (entropyBlockFilter === 'medium' && (b.entropy >= 7.5 || b.entropy <= 1.0)) return false;
      if (q && !formatHex(b.offset, 6).toLowerCase().includes(q) && !String(b.index).includes(q)) return false;
      return true;
    });
    if (entropyBlockSort === 'highest') return [...filtered].sort((a, b) => b.entropy - a.entropy);
    return filtered;
  }, [entropyRes, entropyBlockFilter, entropyBlockSearch, entropyBlockSort]);

  const handleCopyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1400);
  };

  const currentResponse: CommandResponse<unknown> | null =
    activeTab === 'strings'
      ? stringsRes
      : activeTab === 'entropy'
      ? entropyRes
      : activeTab === 'pe'
      ? peRes
      : carveRes;

  const demoDir = engineStatus?.presets.demoEvidenceDir;

  return (
    <div className="space-y-5">
      {/* Mode selector + target bar */}
      <div className="glass-panel rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1.5">
            {[
              { id: 'strings' as const, label: 'Strings', Icon: FileCode2 },
              { id: 'entropy' as const, label: 'Entropy', Icon: Activity },
              { id: 'pe' as const, label: 'PE Structure', Icon: Cpu },
              { id: 'carve' as const, label: 'File Carver', Icon: Scissors },
            ].map(({ id, label, Icon }) => (
              <button
                key={id}
                type="button"
                onClick={() => onTabChange(id)}
                className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
                  activeTab === id
                    ? 'border-pink-500/40 bg-[#ffd8ee] text-[#962266]'
                    : 'border-[#c8a9de] bg-[#f5e6fa] text-[#6c4b87] hover:border-[#7c5699] hover:text-[#3c1e52]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </button>
            ))}
          </div>

          {demoDir && (
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => {
                  const p = `${demoDir}\\memory_slice.bin`;
                  onTargetPathChange(p);
                  runActive(activeTab === 'pe' ? 'strings' : activeTab, p);
                  if (activeTab === 'pe') onTabChange('strings');
                }}
                className="rounded-md border border-[#7c5699] bg-[#f4e4fc]/80 px-2.5 py-1 font-mono text-[11px] text-[#962266] hover:border-pink-500/40"
              >
                memory_slice.bin
              </button>
              <button
                type="button"
                onClick={() => {
                  const p = `${demoDir}\\utility_stub.bin`;
                  onTargetPathChange(p);
                  onTabChange('pe');
                  runActive('pe', p);
                }}
                className="rounded-md border border-[#7c5699] bg-[#f4e4fc]/80 px-2.5 py-1 font-mono text-[11px] text-[#682c9e] hover:border-violet-500/40"
              >
                utility_stub.bin (PE)
              </button>
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            runActive();
          }}
          className="flex flex-col gap-2.5 sm:flex-row"
        >
          <input
            type="text"
            value={targetPath}
            onChange={(e) => onTargetPathChange(e.target.value)}
            placeholder="Select a single evidence file for deep dive inspection..."
            className="flex-1 rounded-lg border border-[#7c5699]/90 bg-[#fffafe] px-3.5 py-2.5 font-mono text-xs text-[#2f1542] placeholder-[#9676ad] focus:border-pink-500 focus:outline-none"
          />
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setPickerOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc]/80 px-3.5 py-2.5 text-xs font-medium text-[#3c1e52] hover:border-pink-500/40"
            >
              <FolderOpen className="h-4 w-4 text-[#b83280]" />
              Browse
            </button>
            <button
              type="submit"
              disabled={loading}
              className="btn-primary-glow inline-flex items-center gap-1.5 rounded-xl px-4 py-2.5 text-xs font-bold disabled:opacity-50"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              Run {activeTab === 'carve' ? 'Scan-Only Carve' : activeTab}
            </button>
          </div>
        </form>

        {/* Per-tab options */}
        {activeTab === 'strings' && (
          <div className="flex flex-wrap items-center gap-4 border-t border-[#c8a9de]/80 pt-3 text-xs text-[#52326b]">
            <label className="inline-flex items-center gap-2">
              <span className="text-[#6c4b87]">--min-length</span>
              <input
                type="number"
                min={1}
                max={4096}
                value={minLength}
                onChange={(e) => setMinLength(Math.max(1, Number(e.target.value) || 4))}
                className="w-20 rounded border border-[#7c5699] bg-[#fffafe] px-2 py-1 font-mono text-xs"
              />
            </label>
            <label className="inline-flex items-center gap-2">
              <span className="text-[#6c4b87]">--max-strings</span>
              <input
                type="number"
                min={1}
                max={100000}
                value={maxStrings}
                onChange={(e) => setMaxStrings(Math.max(1, Number(e.target.value) || 2000))}
                className="w-24 rounded border border-[#7c5699] bg-[#fffafe] px-2 py-1 font-mono text-xs"
              />
            </label>
          </div>
        )}

        {activeTab === 'entropy' && (
          <div className="flex flex-wrap items-center gap-4 border-t border-[#c8a9de]/80 pt-3 text-xs text-[#52326b]">
            <label className="inline-flex items-center gap-2">
              <span className="text-[#6c4b87]">--block-size</span>
              <select
                value={blockSize}
                onChange={(e) => setBlockSize(Number(e.target.value))}
                className="rounded border border-[#7c5699] bg-[#fffafe] px-2.5 py-1 font-mono text-xs"
              >
                {[512, 1024, 2048, 4096, 8192, 16384, 65536].map((sz) => (
                  <option key={sz} value={sz}>
                    {sz} bytes ({formatBytes(sz)})
                  </option>
                ))}
              </select>
            </label>
          </div>
        )}

        {activeTab === 'carve' && (
          <div className="flex flex-wrap items-center gap-2 border-t border-[#c8a9de]/80 pt-3 text-xs">
            <span className="text-[#6c4b87] mr-1">Formats:</span>
            {ALL_CARVE_FORMATS.map((fmt) => {
              const active = carveFormats.includes(fmt);
              return (
                <button
                  key={fmt}
                  type="button"
                  onClick={() =>
                    setCarveFormats((prev) =>
                      prev.includes(fmt) ? prev.filter((x) => x !== fmt) : [...prev, fmt],
                    )
                  }
                  className={`rounded-md border px-2.5 py-1 font-mono text-[11px] uppercase transition ${
                    active
                      ? 'border-pink-500/40 bg-[#ffd8ee] text-[#962266]'
                      : 'border-[#c8a9de] bg-[#fffafe] text-[#7c5a99]'
                  }`}
                >
                  {fmt}
                </button>
              );
            })}
            <span className="ml-auto text-[11px] text-[#186947]/90">Default mode: Scan-only (writes nothing)</span>
          </div>
        )}
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-[#ffdce8] p-4 text-xs text-[#7a1638]">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div className="whitespace-pre-wrap font-mono">{error}</div>
        </div>
      )}

      <CommandAuditBar response={currentResponse} filename={`meowsec-${activeTab}.json`} />

      {/* STRINGS RESULTS */}
      {activeTab === 'strings' && stringsRes?.data && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Status</div>
              <div className="mt-1.5"><StatusPill status={stringsRes.data.status} /></div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Total Strings</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#2b113d]">{stringsRes.data.summary.total_strings}</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">ASCII</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#a82673]">{stringsRes.data.encoding_counts.ascii || 0}</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">UTF-16LE</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#7636b0]">{stringsRes.data.encoding_counts['utf-16le'] || 0}</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5 col-span-2 sm:col-span-1">
              <div className="text-[11px] uppercase text-[#7c5a99]">Bytes Scanned</div>
              <div className="mt-1 font-mono text-lg font-bold text-[#3c1e52]">{formatBytes(stringsRes.data.summary.bytes_scanned)}</div>
            </div>
          </div>

          <div className="glass-panel overflow-hidden rounded-2xl">
            <RetroWindowBar
              title="STRINGS_LIST.DAT — EXTRACTED TEXT BLOCKS"
              tag={`${filteredStrings.length} / ${stringsRes.data.strings.length} MATCHED`}
            />

            {/* Search + Encoding Filters + Layout/Sort Controls */}
            <div className="space-y-3 border-b border-[#c8a9de] bg-[#fdf4fb] px-4 py-3.5">
              <div className="flex flex-wrap items-center gap-2.5">
                <div className="relative min-w-[230px] flex-1">
                  <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-[#7c5a99]" />
                  <input
                    type="text"
                    value={stringSearch}
                    onChange={(e) => {
                      setStringSearch(e.target.value);
                      setStringVisibleCount(100);
                    }}
                    placeholder="Search extracted strings or hex offset (e.g. http, 0x0010, token)…"
                    className="w-full rounded-xl border-2 border-[#4e2d66] bg-[#fffafe] py-2 pr-9 pl-9 text-xs font-semibold text-[#2f1542] placeholder-[#9676ad] focus:outline-none"
                  />
                  {stringSearch && (
                    <button
                      type="button"
                      onClick={() => setStringSearch('')}
                      aria-label="Clear string search"
                      className="absolute top-2 right-2.5 rounded p-0.5 text-[#7c5a99] hover:bg-[#ffe0f1] hover:text-[#321347]"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>

                {/* Block vs Table view switch */}
                <div className="inline-flex overflow-hidden rounded-xl border-2 border-[#4e2d66] bg-[#fff7fc]">
                  <button
                    type="button"
                    onClick={() => setStringLayout('blocks')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-extrabold transition ${
                      stringLayout === 'blocks'
                        ? 'bg-[#ffd8ee] text-[#321347]'
                        : 'text-[#6c4b87] hover:bg-[#fceaf6]'
                    }`}
                  >
                    <LayoutGrid className="h-3.5 w-3.5" /> Blocks
                  </button>
                  <button
                    type="button"
                    onClick={() => setStringLayout('table')}
                    className={`inline-flex items-center gap-1.5 border-l border-[#4e2d66] px-3 py-1.5 text-xs font-extrabold transition ${
                      stringLayout === 'table'
                        ? 'bg-[#ffd8ee] text-[#321347]'
                        : 'text-[#6c4b87] hover:bg-[#fceaf6]'
                    }`}
                  >
                    <List className="h-3.5 w-3.5" /> Table
                  </button>
                </div>

                <select
                  value={stringSort}
                  onChange={(e) => setStringSort(e.target.value as 'offset' | 'longest' | 'shortest')}
                  aria-label="Sort strings"
                  className="rounded-xl border-2 border-[#4e2d66] bg-[#f4e4fc] px-2.5 py-1.5 text-xs font-extrabold text-[#4a2666]"
                >
                  <option value="offset">Sort: Offset ↑</option>
                  <option value="longest">Sort: Longest ↓</option>
                  <option value="shortest">Sort: Shortest ↑</option>
                </select>

                <button
                  type="button"
                  disabled={filteredStrings.length === 0}
                  onClick={() =>
                    handleCopyText(
                      'copy-all',
                      filteredStrings
                        .slice(0, 2000)
                        .map((s) => `${formatHex(s.offset, 6)} [${s.encoding}] ${s.text}`)
                        .join('\n'),
                    )
                  }
                  className="inline-flex items-center gap-1.5 rounded-xl border-2 border-[#4e2d66] bg-[#fff7fc] px-3 py-1.5 text-xs font-extrabold text-[#4a2666] shadow-[2px_2px_0_rgba(78,45,102,0.25)] hover:bg-[#ffe3f3] disabled:opacity-50"
                >
                  {copiedKey === 'copy-all' ? (
                    <Check className="h-3.5 w-3.5 text-[#186947]" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedKey === 'copy-all' ? 'Copied!' : 'Copy Filtered'}
                </button>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {(['all', 'ascii', 'utf-8', 'utf-16le', 'utf-16be'] as const).map((enc) => {
                    const cnt =
                      enc === 'all'
                        ? stringsRes.data!.strings.length
                        : stringsRes.data!.encoding_counts[enc] || 0;
                    return (
                      <button
                        key={enc}
                        type="button"
                        onClick={() => {
                          setEncodingFilter(enc);
                          setStringVisibleCount(100);
                        }}
                        className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] font-bold transition ${
                          encodingFilter === enc
                            ? 'border-[#4e2d66] bg-[#ffd8ee] text-[#962266] shadow-[1px_1px_0_rgba(78,45,102,0.25)]'
                            : 'border-[#c8a9de] bg-[#fffafe] text-[#6c4b87] hover:border-[#4e2d66] hover:text-[#3c1e52]'
                        }`}
                      >
                        {enc} <span className="opacity-70">({cnt})</span>
                      </button>
                    );
                  })}
                </div>
                <div className="font-mono text-[11px] font-semibold text-[#6c4b87]">
                  Showing {Math.min(stringVisibleCount, filteredStrings.length)} of {filteredStrings.length} matching string
                  {filteredStrings.length === 1 ? '' : 's'}
                  {stringSearch.trim() ? ` for "${stringSearch.trim()}"` : ''}
                </div>
              </div>
            </div>

            {/* String Blocks View */}
            {stringLayout === 'blocks' ? (
              <div className="max-h-[540px] space-y-2.5 overflow-auto p-4">
                {filteredStrings.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-[#c8a9de] p-8 text-center text-xs font-semibold text-[#7c5a99]">
                    No extracted strings match your current search or encoding filter.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                    {filteredStrings.slice(0, stringVisibleCount).map((s, idx) => {
                      const itemKey = `${s.offset}-${idx}`;
                      return (
                        <div
                          key={itemKey}
                          className="group rounded-xl border-[1.5px] border-[#c8a9de] bg-[#fff9fd] p-3 shadow-[2px_2px_0_rgba(78,45,102,0.14)] transition hover:border-[#4e2d66] hover:bg-[#fdf0f9]"
                        >
                          <div className="mb-1.5 flex items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                              <span className="rounded border border-[#4e2d66] bg-[#ffe0f1] px-1.5 py-0.5 font-extrabold text-[#962266]">
                                {formatHex(s.offset, 6)}
                              </span>
                              <span className="rounded border border-[#c8a9de] bg-[#f4e4fc] px-1.5 py-0.5 font-bold uppercase text-[#52326b]">
                                {s.encoding}
                              </span>
                              <span className="text-[#7c5a99]">
                                {s.char_length} ch · {s.byte_length} B
                              </span>
                              {s.truncated && (
                                <span className="rounded bg-[#ffedc2] px-1.5 py-0.5 text-[9px] font-bold text-[#6e4609]">
                                  truncated
                                </span>
                              )}
                            </div>
                            <button
                              type="button"
                              onClick={() => handleCopyText(itemKey, s.text)}
                              title="Copy string"
                              className="rounded-md border border-transparent p-1 text-[#7c5a99] transition hover:border-[#4e2d66] hover:bg-[#ffe0f1] hover:text-[#321347]"
                            >
                              {copiedKey === itemKey ? (
                                <Check className="h-3.5 w-3.5 text-[#186947]" />
                              ) : (
                                <Copy className="h-3.5 w-3.5" />
                              )}
                            </button>
                          </div>
                          <div className="well-recessed rounded-lg px-2.5 py-2 font-mono text-xs leading-relaxed break-all text-[#2f1542]">
                            <HighlightMatch text={s.text} query={stringSearch} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                {filteredStrings.length > stringVisibleCount && (
                  <div className="flex items-center justify-center gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => setStringVisibleCount((c) => c + 150)}
                      className="rounded-xl border-2 border-[#4e2d66] bg-[#ffd8ee] px-4 py-1.5 text-xs font-extrabold text-[#321347] shadow-[2px_2px_0_rgba(78,45,102,0.28)] hover:bg-[#ffc6e5]"
                    >
                      Load 150 more ({filteredStrings.length - stringVisibleCount} remaining)
                    </button>
                  </div>
                )}
              </div>
            ) : (
              /* Compact Table View */
              <div className="max-h-[540px] overflow-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead className="sticky top-0 bg-[#f5e6fa] text-[11px] uppercase text-[#6c4b87]">
                    <tr>
                      <th className="px-4 py-2">Offset</th>
                      <th className="px-4 py-2">Encoding</th>
                      <th className="px-4 py-2">Length</th>
                      <th className="px-4 py-2">Extracted String</th>
                      <th className="px-3 py-2 text-right">Copy</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e2cdef]/70">
                    {filteredStrings.slice(0, stringVisibleCount).map((s, idx) => {
                      const itemKey = `tbl-${s.offset}-${idx}`;
                      return (
                        <tr key={itemKey} className="hover:bg-[#f4e4fc]/40">
                          <td className="px-4 py-2 whitespace-nowrap font-bold text-[#a82673]">{formatHex(s.offset, 6)}</td>
                          <td className="px-4 py-2 whitespace-nowrap">
                            <span className="rounded bg-[#f4e4fc] px-1.5 py-0.5 text-[10px] text-[#52326b]">{s.encoding}</span>
                          </td>
                          <td className="px-4 py-2 whitespace-nowrap text-[#6c4b87]">{s.char_length} ch</td>
                          <td className="px-4 py-2 break-all text-[#2f1542]">
                            <HighlightMatch text={s.text} query={stringSearch} />
                          </td>
                          <td className="px-3 py-2 text-right">
                            <button
                              type="button"
                              onClick={() => handleCopyText(itemKey, s.text)}
                              className="rounded p-1 text-[#7c5a99] hover:bg-[#ffe0f1] hover:text-[#321347]"
                              title="Copy string"
                            >
                              {copiedKey === itemKey ? (
                                <Check className="h-3.5 w-3.5 text-[#186947]" />
                              ) : (
                                <Copy className="h-3.5 w-3.5" />
                              )}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                {filteredStrings.length > stringVisibleCount && (
                  <div className="flex items-center justify-center border-t border-[#e2cdef] py-3">
                    <button
                      type="button"
                      onClick={() => setStringVisibleCount((c) => c + 150)}
                      className="rounded-xl border-2 border-[#4e2d66] bg-[#ffd8ee] px-4 py-1.5 text-xs font-extrabold text-[#321347]"
                    >
                      Load 150 more ({filteredStrings.length - stringVisibleCount} remaining)
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ENTROPY RESULTS */}
      {activeTab === 'entropy' && entropyRes?.data && (
        <div className="space-y-4">
          <ForensicDisclaimerBanner text={entropyRes.data.disclaimer?.statement} />
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Whole File</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#a82673]">
                {entropyRes.data.whole_file.entropy.toFixed(4)}
              </div>
              <div className="text-[10px] text-[#7c5a99]">bits / byte</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Min Block</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#186947]">{entropyRes.data.summary.min.toFixed(4)}</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Max Block</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#943f0e]">{entropyRes.data.summary.max.toFixed(4)}</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Mean ± StdDev</div>
              <div className="mt-1 font-mono text-base font-bold text-[#2f1542]">
                {entropyRes.data.summary.mean.toFixed(3)} ± {entropyRes.data.summary.stddev.toFixed(3)}
              </div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5 col-span-2 sm:col-span-1">
              <div className="text-[11px] uppercase text-[#7c5a99]">Total Blocks</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#2b113d]">{entropyRes.data.summary.total_blocks}</div>
            </div>
          </div>

          <EntropyChart report={entropyRes.data} />

          {/* Interactive Block-by-Block Entropy Breakdown */}
          <div className="glass-panel overflow-hidden rounded-2xl">
            <RetroWindowBar
              title="ENTROPY_BLOCKS.DAT — PER-BLOCK SHANNON BREAKDOWN"
              tag={`${filteredEntropyBlocks.length} BLOCKS`}
              accent="lavender"
            />
            <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#c8a9de] bg-[#fdf4fb] px-4 py-3">
              <div className="flex flex-wrap gap-1.5">
                {([
                  { id: 'all', label: `All (${entropyBlockCounts.all})` },
                  { id: 'high', label: `High >= 7.5 (${entropyBlockCounts.high})` },
                  { id: 'medium', label: `Medium (${entropyBlockCounts.medium})` },
                  { id: 'low', label: `Low <= 1.0 (${entropyBlockCounts.low})` },
                ] as const).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setEntropyBlockFilter(tab.id)}
                    className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] font-bold transition ${
                      entropyBlockFilter === tab.id
                        ? 'border-[#4e2d66] bg-[#ffd8ee] text-[#962266]'
                        : 'border-[#c8a9de] bg-[#fffafe] text-[#6c4b87] hover:border-[#4e2d66]'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#7c5a99]" />
                  <input
                    type="text"
                    value={entropyBlockSearch}
                    onChange={(e) => setEntropyBlockSearch(e.target.value)}
                    placeholder="Filter hex offset…"
                    className="rounded-lg border border-[#4e2d66] bg-[#fffafe] py-1 pr-3 pl-8 font-mono text-xs text-[#2f1542]"
                  />
                </div>
                <select
                  value={entropyBlockSort}
                  onChange={(e) => setEntropyBlockSort(e.target.value as 'offset' | 'highest')}
                  aria-label="Sort entropy blocks"
                  className="rounded-lg border border-[#4e2d66] bg-[#f4e4fc] px-2.5 py-1 font-mono text-[11px] font-bold text-[#4a2666]"
                >
                  <option value="offset">Sort: Offset ↑</option>
                  <option value="highest">Sort: Entropy ↓</option>
                </select>
              </div>
            </div>

            <div className="max-h-72 overflow-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="sticky top-0 bg-[#f5e6fa] text-[10px] uppercase text-[#6c4b87]">
                  <tr>
                    <th className="px-4 py-2">Block #</th>
                    <th className="px-4 py-2">Hex Offset</th>
                    <th className="px-4 py-2 text-right">Size</th>
                    <th className="px-4 py-2 text-right">Entropy (bits/B)</th>
                    <th className="px-4 py-2 w-48">Profile (0–8)</th>
                    <th className="px-4 py-2">Observation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e2cdef]/70">
                  {filteredEntropyBlocks.slice(0, 250).map((b) => {
                    const pct = Math.min(100, Math.max(0, (b.entropy / 8) * 100));
                    const isHigh = b.entropy >= 7.5;
                    const isLow = b.entropy <= 1.0;
                    return (
                      <tr key={b.index} className="hover:bg-[#f4e4fc]/40">
                        <td className="px-4 py-2 text-[#7c5a99]">#{b.index}</td>
                        <td className="px-4 py-2 font-bold text-[#a82673]">{formatHex(b.offset, 6)}</td>
                        <td className="px-4 py-2 text-right text-[#52326b]">{formatBytes(b.size_bytes)}</td>
                        <td className="px-4 py-2 text-right font-extrabold text-[#2f1542]">{b.entropy.toFixed(4)}</td>
                        <td className="px-4 py-2">
                          <div className="h-2.5 w-full overflow-hidden rounded-full border border-[#4e2d66]/35 bg-[#f1e1f7]">
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${pct}%`,
                                background: isHigh
                                  ? 'linear-gradient(90deg, #fb7185, #f43f5e)'
                                  : isLow
                                  ? 'linear-gradient(90deg, #34d399, #10b981)'
                                  : 'linear-gradient(90deg, #f472b6, #a855f7)',
                              }}
                            />
                          </div>
                        </td>
                        <td className="px-4 py-2">
                          {isHigh ? (
                            <span className="rounded border border-[#a84d19] bg-[#ffd8bf] px-2 py-0.5 text-[10px] font-bold text-[#7d360d]">
                              High randomness
                            </span>
                          ) : isLow ? (
                            <span className="rounded border border-[#27855c] bg-[#d0f5e5] px-2 py-0.5 text-[10px] font-bold text-[#14573a]">
                              Low / Uniform
                            </span>
                          ) : (
                            <span className="rounded border border-[#c8a9de] bg-[#f4e4fc] px-2 py-0.5 text-[10px] font-bold text-[#52326b]">
                              Moderate
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                  {filteredEntropyBlocks.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-6 text-center text-xs text-[#7c5a99]">
                        No entropy blocks match this filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* PE RESULTS */}
      {activeTab === 'pe' && peRes?.data && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-4">
            <div className="flex flex-wrap items-center gap-2.5">
              <StatusPill status={peRes.data.status} />
              <span className="font-mono text-xs text-[#52326b]">
                Engine: {peRes.data.engine.name} v{peRes.data.engine.version}
              </span>
              {peRes.data.optional_header && (
                <span className="rounded bg-[#ffd8ee] border border-pink-500/30 px-2 py-0.5 font-mono text-xs text-[#962266]">
                  {peRes.data.optional_header.format}
                </span>
              )}
              {peRes.data.coff_header && (
                <span className="rounded bg-[#f4e4fc] px-2 py-0.5 font-mono text-xs text-[#3c1e52]">
                  {peRes.data.coff_header.machine_name} ({peRes.data.coff_header.machine})
                </span>
              )}
            </div>
            <CopyableCode value={peRes.data.target.sha256} label="SHA-256" truncate />
          </div>

          {(peRes.data.status === 'unsupported' || peRes.data.status === 'malformed') && (
            <div className="flex items-start gap-2.5 rounded-xl border border-[#7c5699] bg-[#fff9fd] p-4 text-xs text-[#52326b]">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#b83280]" />
              <div>
                <strong>Normal PE Inspector Result ({peRes.data.status}):</strong>{' '}
                {peRes.data.warnings?.join(' ') || 'This file is not a valid Windows PE image.'}
              </div>
            </div>
          )}

          {peRes.data.coff_header && peRes.data.optional_header && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-4 space-y-2.5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#6c4b87]">COFF & DOS Headers</h4>
                <dl className="grid grid-cols-2 gap-2 text-xs">
                  <div>
                    <dt className="text-[#7c5a99]">e_magic / e_lfanew</dt>
                    <dd className="font-mono text-[#3c1e52]">
                      {peRes.data.dos_header?.e_magic} / {formatHex(peRes.data.dos_header?.e_lfanew, 4)}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#7c5a99]">TimeDateStamp (UTC)</dt>
                    <dd className="font-mono text-[#3c1e52]">{peRes.data.coff_header.time_date_stamp_utc || '0 (zero)'}</dd>
                  </div>
                  <div>
                    <dt className="text-[#7c5a99]">Sections</dt>
                    <dd className="font-mono text-[#3c1e52]">{peRes.data.coff_header.number_of_sections}</dd>
                  </div>
                  <div>
                    <dt className="text-[#7c5a99]">Subsystem</dt>
                    <dd className="font-mono text-[#a82673]">{peRes.data.optional_header.subsystem_name}</dd>
                  </div>
                  <div>
                    <dt className="text-[#7c5a99]">Image Base</dt>
                    <dd className="font-mono text-[#3c1e52]">{peRes.data.optional_header.image_base_hex}</dd>
                  </div>
                  <div>
                    <dt className="text-[#7c5a99]">Entry Point</dt>
                    <dd className="font-mono text-[#3c1e52]">
                      {formatHex(peRes.data.entry_point?.rva, 6)} ({peRes.data.entry_point?.section || 'unmapped'})
                    </dd>
                  </div>
                </dl>
                <div className="flex flex-wrap gap-1 pt-2">
                  {peRes.data.coff_header.characteristics_flags.map((fl) => (
                    <span key={fl} className="rounded bg-[#f4e4fc] px-2 py-0.5 font-mono text-[10px] text-[#52326b]">{fl}</span>
                  ))}
                  {peRes.data.optional_header.dll_characteristics_flags.map((fl) => (
                    <span key={fl} className="rounded bg-[#ffe0f1] border border-pink-500/20 px-2 py-0.5 font-mono text-[10px] text-[#962266]">{fl}</span>
                  ))}
                </div>
              </div>

              <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-4 space-y-2.5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#6c4b87]">
                  Structural Observations & Anomalies ({peRes.data.anomalies.length})
                </h4>
                <p className="text-[11px] text-[#7c5a99]">
                  Observations describe file bytes only — never scored or classified as malicious.
                </p>
                {peRes.data.anomalies.length > 0 ? (
                  <div className="space-y-2">
                    {peRes.data.anomalies.map((a, i) => (
                      <div key={i} className="rounded-lg border border-[#c8a9de] bg-[#f5e6fa] p-2.5 text-xs">
                        <div className="font-mono font-semibold text-[#824c0c]">{a.code}</div>
                        <div className="mt-0.5 text-[#52326b]">{a.message}</div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="rounded-lg border border-[#c8a9de] bg-[#f5e6fa] p-3 text-xs text-[#6c4b87]">
                    No structural header anomalies observed.
                  </div>
                )}
              </div>
            </div>
          )}

          {peRes.data.sections?.entries?.length > 0 && (
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] overflow-hidden">
              <div className="border-b border-[#c8a9de] px-4 py-3 text-xs font-semibold uppercase tracking-wider text-[#6c4b87]">
                PE Sections ({peRes.data.sections.count} / {peRes.data.sections.total_count})
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead className="bg-[#f5e6fa] text-[11px] uppercase text-[#6c4b87]">
                    <tr>
                      <th className="px-4 py-2">Name</th>
                      <th className="px-4 py-2">Virtual Addr</th>
                      <th className="px-4 py-2">Virtual Size</th>
                      <th className="px-4 py-2">Raw Offset</th>
                      <th className="px-4 py-2">Raw Size</th>
                      <th className="px-4 py-2">Flags</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e2cdef]/70">
                    {peRes.data.sections.entries.map((sec, idx) => (
                      <tr key={idx} className="hover:bg-[#f4e4fc]/40">
                        <td className="px-4 py-2.5 font-semibold text-[#962266]">{sec.name || '(unnamed)'}</td>
                        <td className="px-4 py-2.5 text-[#52326b]">{formatHex(sec.virtual_address, 8)}</td>
                        <td className="px-4 py-2.5 text-[#52326b]">{formatBytes(sec.virtual_size)}</td>
                        <td className="px-4 py-2.5 text-[#52326b]">{formatHex(sec.raw_offset, 8)}</td>
                        <td className="px-4 py-2.5 text-[#52326b]">{formatBytes(sec.raw_size)}</td>
                        <td className="px-4 py-2.5">
                          <div className="flex flex-wrap gap-1">
                            {sec.flags.map((fl) => (
                              <span key={fl} className="rounded bg-[#f4e4fc] px-1.5 py-0.5 text-[10px] text-[#52326b]">{fl}</span>
                            ))}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* CARVE RESULTS */}
      {activeTab === 'carve' && carveRes?.data && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Status</div>
              <div className="mt-1.5"><StatusPill status={carveRes.data.status} /></div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Candidates Found</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#2b113d]">{carveRes.data.summary.candidates_total}</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Valid Boundaries</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#186947]">{carveRes.data.summary.candidates_valid}</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5">
              <div className="text-[11px] uppercase text-[#7c5a99]">Overlapping</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#824c0c]">{carveRes.data.summary.candidates_overlapping}</div>
            </div>
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-3.5 col-span-2 sm:col-span-1">
              <div className="text-[11px] uppercase text-[#7c5a99]">Exported</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#a82673]">{carveRes.data.summary.exports_succeeded}</div>
            </div>
          </div>

          {/* Explicit opt-in export bar */}
          {carveRes.data.candidates.length > 0 && (
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs text-[#52326b]">
                  <strong className="text-[#2f1542]">Opt-In Safe Export:</strong> Requires an explicit{' '}
                  <code>--output-dir</code>. Existing files are never overwritten (<code>already-exists</code>); carved
                  ZIPs are never extracted.
                </div>
                <button
                  type="button"
                  onClick={() => setShowExportPanel((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-pink-500/35 bg-[#ffe8f6] px-3 py-1.5 text-xs font-medium text-[#962266] hover:bg-pink-500/20"
                >
                  <Download className="h-3.5 w-3.5" />
                  {showExportPanel ? 'Hide Export Controls' : 'Configure Safe Export...'}
                </button>
              </div>
              {showExportPanel && (
                <div className="flex flex-col gap-2.5 border-t border-[#c8a9de] pt-3 sm:flex-row">
                  <input
                    type="text"
                    value={exportDir}
                    onChange={(e) => setExportDir(e.target.value)}
                    placeholder="Explicit --output-dir path (e.g. C:\Cases\carved)"
                    className="flex-1 rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                  />
                  <button
                    type="button"
                    onClick={() => setExportDirPickerOpen(true)}
                    className="rounded-lg border border-[#7c5699] bg-[#f4e4fc] px-3 py-2 text-xs text-[#3c1e52]"
                  >
                    Browse Dir
                  </button>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => runCarveExport(true)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-[#7be3b5] px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-[#62d6a3]"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export All Valid
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Candidates Table */}
          <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] overflow-hidden">
            <div className="border-b border-[#c8a9de] px-4 py-3 text-xs font-semibold uppercase tracking-wider text-[#6c4b87]">
              Carved Artifact Candidates ({carveRes.data.candidates.length})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#f5e6fa] font-mono text-[11px] uppercase text-[#6c4b87]">
                  <tr>
                    <th className="px-4 py-2">ID</th>
                    <th className="px-4 py-2">Format</th>
                    <th className="px-4 py-2">Offset</th>
                    <th className="px-4 py-2">Size</th>
                    <th className="px-4 py-2">Validation</th>
                    <th className="px-4 py-2">Boundary & Notes</th>
                    {showExportPanel && <th className="px-4 py-2">Action</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e2cdef]/70">
                  {carveRes.data.candidates.map((c) => (
                    <tr key={c.id} className="hover:bg-[#f4e4fc]/40">
                      <td className="px-4 py-2.5 font-mono font-semibold text-[#a82673]">{c.id}</td>
                      <td className="px-4 py-2.5 font-mono uppercase text-[#2f1542]">{c.format}</td>
                      <td className="px-4 py-2.5 font-mono text-[#52326b]">{formatHex(c.offset, 6)}</td>
                      <td className="px-4 py-2.5 font-mono text-[#52326b]">{formatBytes(c.size_bytes)}</td>
                      <td className="px-4 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          <StatusPill status={c.validation_status} />
                          {c.overlaps_earlier && (
                            <span className="rounded bg-amber-500/15 border border-amber-500/30 px-1.5 py-0.5 font-mono text-[10px] text-[#824c0c]">
                              overlaps {c.overlapping_candidate_id}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-[#52326b]">
                        <div>{c.validation_reason}</div>
                        {c.limitations?.length > 0 && (
                          <div className="mt-0.5 text-[11px] text-[#7c5a99]">{c.limitations.join(' ')}</div>
                        )}
                      </td>
                      {showExportPanel && (
                        <td className="px-4 py-2.5">
                          <button
                            type="button"
                            disabled={loading || c.validation_status !== 'valid'}
                            onClick={() => runCarveExport(false, [c.id])}
                            className="rounded border border-pink-500/35 bg-[#ffe8f6] px-2.5 py-1 text-[11px] text-[#962266] hover:bg-pink-500/20 disabled:opacity-40"
                          >
                            Export
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                  {carveRes.data.candidates.length === 0 && (
                    <tr>
                      <td colSpan={7} className="px-4 py-10 text-center text-[#7c5a99]">
                        No embedded signature candidates found for the selected formats.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Export outcomes */}
          {carveRes.data.exports && carveRes.data.exports.length > 0 && (
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-4 space-y-2.5">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-[#6c4b87]">
                Export Results ({carveRes.data.exports.length})
              </h4>
              <div className="space-y-2">
                {carveRes.data.exports.map((ex, i) => (
                  <div key={i} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#c8a9de] bg-[#f5e6fa] p-3 text-xs">
                    <div className="flex items-center gap-2">
                      {ex.status === 'exported' ? (
                        <CheckCircle2 className="h-4 w-4 text-[#1d7851]" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 text-amber-400" />
                      )}
                      <span className="font-mono font-semibold text-[#a82673]">{ex.id}</span>
                      <StatusPill status={ex.status} />
                      {ex.output_path && <span className="font-mono text-[11px] text-[#52326b]">{ex.output_path}</span>}
                    </div>
                    {ex.sha256 ? (
                      <CopyableCode value={ex.sha256} label="SHA-256" truncate />
                    ) : (
                      <span className="text-[11px] text-[#824c0c]">{ex.error || 'Skipped'}</span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      <PathPickerModal
        open={pickerOpen}
        mode="file"
        engineStatus={engineStatus}
        onSelect={(p) => {
          onTargetPathChange(p);
          runActive(activeTab, p);
        }}
        onClose={() => setPickerOpen(false)}
      />

      <PathPickerModal
        open={exportDirPickerOpen}
        mode="folder"
        engineStatus={engineStatus}
        onSelect={(p) => setExportDir(p)}
        onClose={() => setExportDirPickerOpen(false)}
      />
    </div>
  );
}
