import React, { useMemo, useRef, useState } from 'react';
import {
  FolderSearch,
  FolderOpen,
  Play,
  Square,
  Search,
  AlertTriangle,
  Copy,
  X,
  FileJson,
  Sparkles,
  Loader2,
  AlertCircle,
} from 'lucide-react';
import { cancelJob, formatBytes, loadSampleReport, runBatchStream } from '../api/client';
import type { AnalysisReport, CommandResponse, DeepDiveTab, EngineStatus, FileResult, IntegrityTab } from '../types/meowsec';
import { CommandAuditBar } from '../components/CommandDrawer';
import { FileDossierPanel } from '../components/FileDossierPanel';
import { PathPickerModal } from '../components/PathPickerModal';
import { CopyableCode, ForensicDisclaimerBanner, StatusPill, VerdictBadge } from '../components/StatusBadges';

interface BatchViewProps {
  engineStatus: EngineStatus | null;
  folderPath: string;
  onFolderPathChange: (p: string) => void;
  response: CommandResponse<AnalysisReport> | null;
  onResponse: (res: CommandResponse<AnalysisReport>) => void;
  onLaunchDeepDive: (tab: DeepDiveTab, filePath: string) => void;
  onLaunchIntegrity: (tab: IntegrityTab, filePath: string) => void;
  onHistoryMutated: () => void;
}

export function BatchView({
  engineStatus,
  folderPath,
  onFolderPathChange,
  response,
  onResponse,
  onLaunchDeepDive,
  onLaunchIntegrity,
  onHistoryMutated,
}: BatchViewProps) {
  const [maxFiles, setMaxFiles] = useState(500);
  const [recursive, setRecursive] = useState(true);
  const [skipHidden, setSkipHidden] = useState(false);
  const [followSymlinks, setFollowSymlinks] = useState(false);
  const [owner, setOwner] = useState(false);

  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<{ line: string; current?: number; total?: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pickerOpen, setPickerOpen] = useState(false);

  const [activeTab, setActiveTab] = useState<'files' | 'duplicates' | 'issues'>('files');
  const [search, setSearch] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<string>('all');
  const [selectedFile, setSelectedFile] = useState<FileResult | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const jobIdRef = useRef<string | null>(null);

  const startBatch = async (overridePath?: string) => {
    const dir = (overridePath ?? folderPath).trim();
    if (!dir) {
      setError('Enter a folder path or select one with Browse.');
      return;
    }
    const jobId = `batch-${Date.now()}`;
    jobIdRef.current = jobId;
    const ctrl = new AbortController();
    abortRef.current = ctrl;

    setRunning(true);
    setError(null);
    setProgress({ line: 'Starting read-only directory walk...' });

    try {
      const res = await runBatchStream<AnalysisReport>(
        {
          jobId,
          path: dir,
          maxFiles,
          recursive,
          skipHidden,
          followSymlinks,
          owner,
        },
        (p) => setProgress(p),
        ctrl.signal,
      );
      onResponse(res);
      onHistoryMutated();
      if (!res.hasReport) {
        setError(res.error || res.stderr.join('\n') || `Batch failed (exit ${res.exitCode})`);
      }
    } catch (err) {
      if ((err as Error).name !== 'AbortError') {
        setError(err instanceof Error ? err.message : 'Batch scan failed');
      }
    } finally {
      setRunning(false);
      setProgress(null);
      abortRef.current = null;
      jobIdRef.current = null;
    }
  };

  const handleCancel = async () => {
    if (jobIdRef.current) {
      await cancelJob(jobIdRef.current).catch(() => {});
    }
    abortRef.current?.abort();
  };

  const handleLoadSample = async () => {
    setError(null);
    try {
      const res = await loadSampleReport<AnalysisReport>('batch');
      onResponse(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load sample batch report');
    }
  };

  const report = response?.data;
  const filteredResults = useMemo(() => {
    const list = report?.results || [];
    return list.filter((f) => {
      if (verdictFilter !== 'all' && f.verdict !== verdictFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          f.name.toLowerCase().includes(q) ||
          f.path.toLowerCase().includes(q) ||
          f.type.id.toLowerCase().includes(q) ||
          f.type.description.toLowerCase().includes(q) ||
          f.findings.some((fn) => fn.rule_id.toLowerCase().includes(q) || fn.rule_name.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [report, search, verdictFilter]);

  const summary = report?.summary;
  const sev = summary?.findings_by_severity;

  return (
    <div className="space-y-5">
      {/* Control Panel */}
      <div className="glass-panel rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-[#2b113d]">Folder Forensic Triage (`batch`)</h2>
            <p className="text-xs text-[#6c4b87]">
              Bounded read-only folder sweep with live progress, SHA-256 duplicate grouping, and per-file indicators.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {engineStatus?.presets.demoEvidenceDir && (
              <button
                type="button"
                disabled={running}
                onClick={() => {
                  onFolderPathChange(engineStatus.presets.demoEvidenceDir!);
                  startBatch(engineStatus.presets.demoEvidenceDir!);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-pink-500/35 bg-[#ffe8f6] px-3 py-1.5 text-xs font-medium text-[#962266] transition hover:bg-pink-500/20"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Triage Demo Case
              </button>
            )}
            <button
              type="button"
              onClick={handleLoadSample}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc]/80 px-3 py-1.5 text-xs text-[#3c1e52] hover:border-pink-500/40"
            >
              <FileJson className="h-3.5 w-3.5 text-purple-400" />
              Sample Batch JSON
            </button>
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            startBatch();
          }}
          className="flex flex-col gap-2.5 sm:flex-row"
        >
          <input
            type="text"
            value={folderPath}
            onChange={(e) => onFolderPathChange(e.target.value)}
            placeholder="C:\Users\...\samples\demo_case\evidence"
            className="flex-1 rounded-lg border border-[#7c5699]/90 bg-[#fffafe] px-3.5 py-2.5 font-mono text-xs text-[#2f1542] placeholder-[#9676ad] focus:border-pink-500 focus:outline-none focus:ring-1 focus:ring-pink-500/40"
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
            {running ? (
              <button
                type="button"
                onClick={handleCancel}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500 px-4 py-2.5 text-xs font-semibold text-[#2b113d] hover:bg-rose-400"
              >
                <Square className="h-3.5 w-3.5" />
                Cancel
              </button>
            ) : (
              <button
                type="submit"
                className="btn-primary-glow inline-flex items-center gap-1.5 rounded-xl px-4 py-2.5 text-xs font-bold"
              >
                <Play className="h-4 w-4" />
                Run Batch Triage
              </button>
            )}
          </div>
        </form>

        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-[#c8a9de]/80 pt-3 text-xs text-[#52326b]">
          <label className="inline-flex items-center gap-2">
            <span className="text-[#6c4b87]">--max-files</span>
            <input
              type="number"
              min={1}
              max={100000}
              value={maxFiles}
              onChange={(e) => setMaxFiles(Math.max(1, Number(e.target.value) || 500))}
              className="w-24 rounded-md border border-[#7c5699] bg-[#fffafe] px-2 py-1 font-mono text-xs text-[#2f1542]"
            />
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input type="checkbox" checked={recursive} onChange={(e) => setRecursive(e.target.checked)} className="accent-pink-500" />
            <span>Recursive</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input type="checkbox" checked={skipHidden} onChange={(e) => setSkipHidden(e.target.checked)} className="accent-pink-500" />
            <span>Skip hidden</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input type="checkbox" checked={followSymlinks} onChange={(e) => setFollowSymlinks(e.target.checked)} className="accent-pink-500" />
            <span>Follow symlinks</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input type="checkbox" checked={owner} onChange={(e) => setOwner(e.target.checked)} className="accent-pink-500" />
            <span>Resolve owner</span>
          </label>
        </div>

        {running && progress && (
          <div className="space-y-2 rounded-lg border border-pink-500/30 bg-[#ffeaf6] p-3">
            <div className="flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-2 font-mono text-[#962266]">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-[#b83280]" />
                {progress.line}
              </span>
              {progress.current && progress.total && (
                <span className="font-mono text-[#a82673]">
                  {Math.round((progress.current / progress.total) * 100)}%
                </span>
              )}
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-[#f4e4fc]">
              <div
                className="h-full bg-pink-400 transition-all"
                style={{
                  width:
                    progress.current && progress.total
                      ? `${Math.min(100, (progress.current / progress.total) * 100)}%`
                      : '45%',
                }}
              />
            </div>
          </div>
        )}
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-[#ffdce8] p-4 text-xs text-[#7a1638]">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div className="whitespace-pre-wrap font-mono">{error}</div>
        </div>
      )}

      <CommandAuditBar response={response} filename="meowsec-batch-report.json" />

      {report && summary ? (
        <>
          <ForensicDisclaimerBanner text={report.disclaimer?.statement} />

          {/* Finding F-5 Honesty Banner: partial/failed/truncated notice */}
          {(summary.files_partial > 0 || summary.files_failed > 0 || report.truncated) && (
            <div className="flex items-start gap-3 rounded-xl border border-amber-500/40 bg-[#fff2cc] p-4 text-xs text-[#73420a]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <div>
                <strong>Incomplete Coverage Notice:</strong>{' '}
                {report.truncated && 'Scan stopped at --max-files limit. '}
                {summary.files_partial > 0 && `${summary.files_partial} file(s) were only partially read. `}
                {summary.files_failed > 0 && `${summary.files_failed} file(s) failed to analyse. `}
                Inspect individual file statuses and the Warnings/Errors tab before drawing conclusions.
              </div>
            </div>
          )}

          {/* KPI Strip */}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <div className="glass-panel rounded-2xl p-4">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#7c5a99]">Files Analysed</div>
              <div className="font-display mt-1 text-2xl font-bold text-[#2b113d]">{summary.files_analyzed}</div>
              <div className="mt-0.5 font-mono text-[11px] text-[#6c4b87]">
                {formatBytes(summary.total_bytes)} · {report.directories_visited ?? 1} dir(s)
              </div>
            </div>
            <div className="glass-panel rounded-2xl p-4">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#7c5a99]">Suspicious Files</div>
              <div className="font-display mt-1 text-2xl font-bold text-[#943f0e]">{summary.suspicious_files}</div>
              <div className="mt-1">
                <VerdictBadge verdict={summary.verdict} />
              </div>
            </div>
            <div className="glass-panel rounded-2xl p-4">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#7c5a99]">Total Indicators</div>
              <div className="font-display mt-1 text-2xl font-bold text-[#a82673]">{summary.findings_total}</div>
              <div className="mt-1 flex flex-wrap gap-1.5 font-mono text-[10px]">
                {sev && (
                  <>
                    <span className="text-rose-400">C:{sev.critical}</span>
                    <span className="text-orange-400">H:{sev.high}</span>
                    <span className="text-[#824c0c]">M:{sev.medium}</span>
                    <span className="text-purple-400">L:{sev.low}</span>
                    <span className="text-[#6c4b87]">I:{sev.info}</span>
                  </>
                )}
              </div>
            </div>
            <div className="glass-panel rounded-2xl p-4">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#7c5a99]">Duplicate Groups</div>
              <div className="font-display mt-1 text-2xl font-bold text-[#7636b0]">{summary.duplicates.groups}</div>
              <div className="mt-0.5 text-[11px] text-[#6c4b87]">
                {summary.duplicates.duplicate_files} copies ({formatBytes(summary.duplicates.redundant_bytes)} redundant)
              </div>
            </div>
            <div className="glass-panel rounded-2xl p-4 col-span-2 lg:col-span-1">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#7c5a99]">Coverage Health</div>
              <div className="font-display mt-1 text-2xl font-bold text-[#186947]">
                {summary.files_analyzed - summary.files_failed - summary.files_partial}/{summary.files_analyzed}
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-[#6c4b87]">
                {summary.files_partial} partial · {summary.files_failed} failed
              </div>
            </div>
          </div>

          {/* Visual Breakdown Bars (File Types & Severity Profile) */}
          {(() => {
            const typeCounts = new Map<string, number>();
            for (const item of report.results) {
              const id = item.type?.id || 'unknown';
              typeCounts.set(id, (typeCounts.get(id) || 0) + 1);
            }
            const sortedTypes = [...typeCounts.entries()].sort((a, b) => b[1] - a[1]);
            const palette = ['bg-pink-400', 'bg-purple-400', 'bg-violet-400', 'bg-emerald-400', 'bg-amber-400', 'bg-rose-400', 'bg-slate-400'];
            const totalFindings = Math.max(1, summary.findings_total);
            return (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <div className="glass-panel rounded-2xl p-4 space-y-2.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#6c4b87]">
                      Detected Content Types
                    </span>
                    <span className="font-mono text-[10px] text-[#7c5a99]">{sortedTypes.length} distinct formats</span>
                  </div>
                  <div className="flex h-2.5 overflow-hidden rounded-full bg-[#fff9fd]">
                    {sortedTypes.map(([id, cnt], idx) => (
                      <div
                        key={id}
                        style={{ width: `${(cnt / Math.max(1, report.results.length)) * 100}%` }}
                        className={`${palette[idx % palette.length]} transition-all`}
                        title={`${id}: ${cnt} file(s)`}
                      />
                    ))}
                  </div>
                  <div className="flex flex-wrap gap-2 font-mono text-[10px] text-[#52326b]">
                    {sortedTypes.slice(0, 12).map(([id, cnt], idx) => (
                      <span key={id} className="inline-flex items-center gap-1.5">
                        <span className={`h-2 w-2 rounded-full ${palette[idx % palette.length]}`} />
                        {id} <span className="text-[#7c5a99]">({cnt})</span>
                      </span>
                    ))}
                  </div>
                </div>

                <div className="glass-panel rounded-2xl p-4 space-y-2.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#6c4b87]">
                      Indicator Severity Mix
                    </span>
                    <span className="font-mono text-[10px] text-[#7c5a99]">{summary.findings_total} indicator(s)</span>
                  </div>
                  <div className="flex h-2.5 overflow-hidden rounded-full bg-[#fff9fd]">
                    {sev && summary.findings_total > 0 ? (
                      <>
                        {sev.critical > 0 && <div style={{ width: `${(sev.critical / totalFindings) * 100}%` }} className="bg-rose-500" />}
                        {sev.high > 0 && <div style={{ width: `${(sev.high / totalFindings) * 100}%` }} className="bg-orange-400" />}
                        {sev.medium > 0 && <div style={{ width: `${(sev.medium / totalFindings) * 100}%` }} className="bg-amber-400" />}
                        {sev.low > 0 && <div style={{ width: `${(sev.low / totalFindings) * 100}%` }} className="bg-purple-400" />}
                        {sev.info > 0 && <div style={{ width: `${(sev.info / totalFindings) * 100}%` }} className="bg-slate-400" />}
                      </>
                    ) : (
                      <div className="w-full bg-[#f4e4fc]/80" />
                    )}
                  </div>
                  <div className="flex flex-wrap gap-3 font-mono text-[10px] text-[#52326b]">
                    <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-rose-500" /> Critical {sev?.critical ?? 0}</span>
                    <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-orange-400" /> High {sev?.high ?? 0}</span>
                    <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-amber-400" /> Medium {sev?.medium ?? 0}</span>
                    <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-purple-400" /> Low {sev?.low ?? 0}</span>
                    <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-slate-400" /> Info {sev?.info ?? 0}</span>
                  </div>
                </div>
              </div>
            );
          })()}

          {/* Tabs */}
          <div className="glass-panel rounded-2xl overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#c8a9de] px-4 py-3">
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() => setActiveTab('files')}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    activeTab === 'files'
                      ? 'bg-[#ffd8ee] text-[#962266] border border-pink-500/30'
                      : 'text-[#6c4b87] hover:text-[#3c1e52]'
                  }`}
                >
                  Analysed Files ({report.results.length})
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('duplicates')}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    activeTab === 'duplicates'
                      ? 'bg-[#ffd8ee] text-[#962266] border border-pink-500/30'
                      : 'text-[#6c4b87] hover:text-[#3c1e52]'
                  }`}
                >
                  Duplicate Groups ({report.duplicate_groups?.length || 0})
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('issues')}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    activeTab === 'issues'
                      ? 'bg-[#ffd8ee] text-[#962266] border border-pink-500/30'
                      : 'text-[#6c4b87] hover:text-[#3c1e52]'
                  }`}
                >
                  Warnings & Errors ({(report.warnings?.length || 0) + (report.errors?.length || 0)})
                </button>
              </div>

              {activeTab === 'files' && (
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative">
                    <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#7c5a99]" />
                    <input
                      type="text"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Filter name, type, rule..."
                      className="rounded-lg border border-[#7c5699] bg-[#fffafe] py-1.5 pr-3 pl-8 text-xs text-[#3c1e52] placeholder-[#9676ad] focus:border-pink-500 focus:outline-none"
                    />
                  </div>
                  <select
                    value={verdictFilter}
                    onChange={(e) => setVerdictFilter(e.target.value)}
                    className="rounded-lg border border-[#7c5699] bg-[#fffafe] px-2.5 py-1.5 text-xs text-[#3c1e52] focus:border-pink-500 focus:outline-none"
                  >
                    <option value="all">All indicators</option>
                    <option value="highly-suspicious">Highly Suspicious</option>
                    <option value="suspicious">Suspicious</option>
                    <option value="not-suspicious">No Indicators</option>
                  </select>
                </div>
              )}
            </div>

            {activeTab === 'files' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#f5e6fa] text-[11px] uppercase tracking-wider text-[#6c4b87]">
                    <tr>
                      <th className="px-4 py-2.5">File</th>
                      <th className="px-4 py-2.5">Detected Type</th>
                      <th className="px-4 py-2.5">Size</th>
                      <th className="px-4 py-2.5">Engine / Format</th>
                      <th className="px-4 py-2.5">Findings</th>
                      <th className="px-4 py-2.5">Status</th>
                      <th className="px-4 py-2.5">Indicator Level</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e2cdef]/80">
                    {filteredResults.map((f) => (
                      <tr
                        key={f.path}
                        onClick={() => setSelectedFile(f)}
                        className="cursor-pointer transition hover:bg-[#f4e4fc]/50"
                      >
                        <td className="px-4 py-3">
                          <div className="font-mono font-medium text-[#962266]">{f.name}</div>
                          {f.extension_mismatch?.mismatched && (
                            <span className="mt-0.5 inline-block rounded bg-orange-500/15 px-1.5 py-0.5 font-mono text-[10px] text-[#943f0e]">
                              ext mismatch (.{f.extension} ≠ {f.type.id})
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          <div className="text-[#3c1e52]">{f.type.description}</div>
                          <div className="font-mono text-[10px] text-[#7c5a99]">
                            {f.type.id} · {f.type.source}
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-[#52326b] whitespace-nowrap">{formatBytes(f.size_bytes)}</td>
                        <td className="px-4 py-3 font-mono text-[11px]">
                          {f.format_extraction ? (
                            <span className="rounded border border-pink-500/30 bg-[#ffe8f6] px-2 py-0.5 text-[#962266]">
                              {f.format_extraction.engine}
                            </span>
                          ) : f.metadata?.provider && f.metadata.provider !== 'builtin' ? (
                            <span className="rounded border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 text-[#682c9e]">
                              {f.metadata.provider}
                            </span>
                          ) : (
                            <span className="text-[#7c5a99]">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-[#3c1e52]">{f.findings.length}</td>
                        <td className="px-4 py-3">
                          <StatusPill status={f.status} />
                        </td>
                        <td className="px-4 py-3">
                          <VerdictBadge verdict={f.verdict} />
                        </td>
                      </tr>
                    ))}
                    {filteredResults.length === 0 && (
                      <tr>
                        <td colSpan={7} className="px-4 py-10 text-center text-[#7c5a99]">
                          No files match the current filter.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}

            {activeTab === 'duplicates' && (
              <div className="p-4 space-y-3">
                {report.duplicate_groups && report.duplicate_groups.length > 0 ? (
                  report.duplicate_groups.map((grp) => (
                    <div key={grp.sha256} className="rounded-lg border border-[#c8a9de] bg-[#f5e6fa] p-4 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <Copy className="h-4 w-4 text-violet-400" />
                          <CopyableCode value={grp.sha256} label="SHA-256" truncate />
                        </div>
                        <span className="font-mono text-xs text-[#6c4b87]">
                          {grp.files.length} identical files · {formatBytes(grp.size_bytes)} each ({formatBytes(grp.redundant_bytes)} redundant)
                        </span>
                      </div>
                      <ul className="space-y-1 pl-6 font-mono text-xs text-[#52326b] list-disc">
                        {grp.files.map((fp) => (
                          <li key={fp} className="break-all">{fp}</li>
                        ))}
                      </ul>
                    </div>
                  ))
                ) : (
                  <div className="py-8 text-center text-xs text-[#7c5a99]">No duplicate SHA-256 groups detected in this folder.</div>
                )}
              </div>
            )}

            {activeTab === 'issues' && (
              <div className="p-4 space-y-3 text-xs">
                {report.errors.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-semibold text-[#8c1a40]">Errors ({report.errors.length})</h4>
                    {report.errors.map((e, i) => (
                      <div key={i} className="rounded-lg border border-rose-500/30 bg-[#ffdce8] p-2.5 font-mono text-[#7a1638]">
                        {e}
                      </div>
                    ))}
                  </div>
                )}
                {report.warnings.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-semibold text-[#824c0c]">Warnings ({report.warnings.length})</h4>
                    {report.warnings.map((w, i) => (
                      <div key={i} className="rounded-lg border border-amber-500/30 bg-[#fff2cc] p-2.5 text-[#73420a]">
                        {w}
                      </div>
                    ))}
                  </div>
                )}
                {report.errors.length === 0 && report.warnings.length === 0 && (
                  <div className="py-8 text-center text-[#7c5a99]">No warnings or errors reported.</div>
                )}
              </div>
            )}
          </div>
        </>
      ) : (
        !running && (
          <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-[#c8a9de] bg-[#faf0fb] px-6 py-16 text-center">
            <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-[#c8a9de] bg-[#fff9fd] text-purple-400">
              <FolderSearch className="h-6 w-6" />
            </div>
            <h3 className="text-sm font-semibold text-[#3c1e52]">Ready for Folder Triage</h3>
            <p className="mt-1 max-w-md text-xs text-[#6c4b87]">
              Click <strong>Triage Demo Case</strong> to inspect all 9 synthetic forensic evidence files, or select any local folder to scan recursively.
            </p>
          </div>
        )
      )}

      {/* Slide-over Dossier Drawer for clicked row */}
      {selectedFile && (
        <div className="fixed inset-0 z-50 flex justify-end bg-[#2c1540]/55 backdrop-blur-sm">
          <div className="flex h-full w-full max-w-4xl flex-col border-l border-[#c8a9de] bg-[#f4e7f9] shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#c8a9de] bg-[#fff9fd] px-5 py-3.5">
              <div className="min-w-0">
                <div className="text-xs uppercase tracking-wider text-[#b83280]">File Dossier Inspector</div>
                <div className="truncate font-mono text-sm font-semibold text-[#2b113d]">{selectedFile.name}</div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedFile(null)}
                className="rounded-lg border border-[#7c5699] bg-[#f4e4fc] p-1.5 text-[#52326b] hover:text-[#2b113d]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-5">
              <FileDossierPanel
                file={selectedFile}
                onLaunchDeepDive={(tab, fp) => {
                  setSelectedFile(null);
                  onLaunchDeepDive(tab, fp);
                }}
                onLaunchIntegrity={(tab, fp) => {
                  setSelectedFile(null);
                  onLaunchIntegrity(tab, fp);
                }}
              />
            </div>
          </div>
        </div>
      )}

      <PathPickerModal
        open={pickerOpen}
        mode="folder"
        engineStatus={engineStatus}
        onSelect={(p) => {
          onFolderPathChange(p);
          startBatch(p);
        }}
        onClose={() => setPickerOpen(false)}
      />
    </div>
  );
}
