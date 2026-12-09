import React, { useRef, useState } from 'react';
import {
  FileSearch,
  FolderOpen,
  Upload,
  Loader2,
  AlertCircle,
  Play,
  FileJson,
} from 'lucide-react';
import { loadSampleReport, runCommand, stageUploadedFile } from '../api/client';
import type { AnalysisReport, CommandResponse, DeepDiveTab, EngineStatus, IntegrityTab } from '../types/meowsec';
import { CommandAuditBar } from '../components/CommandDrawer';
import { FileDossierPanel } from '../components/FileDossierPanel';
import { PathPickerModal } from '../components/PathPickerModal';
import { ForensicDisclaimerBanner } from '../components/StatusBadges';

interface AnalyzeViewProps {
  engineStatus: EngineStatus | null;
  targetPath: string;
  onTargetPathChange: (p: string) => void;
  response: CommandResponse<AnalysisReport> | null;
  onResponse: (res: CommandResponse<AnalysisReport>) => void;
  onLaunchDeepDive: (tab: DeepDiveTab, filePath: string) => void;
  onLaunchIntegrity: (tab: IntegrityTab, filePath: string) => void;
  onHistoryMutated: () => void;
}

export function AnalyzeView({
  engineStatus,
  targetPath,
  onTargetPathChange,
  response,
  onResponse,
  onLaunchDeepDive,
  onLaunchIntegrity,
  onHistoryMutated,
}: AnalyzeViewProps) {
  const [owner, setOwner] = useState(false);
  const [noHashes, setNoHashes] = useState(false);
  const [noMetadata, setNoMetadata] = useState(false);
  const [noDetection, setNoDetection] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [uploading, setUploading] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const executeAnalyze = async (overridePath?: string) => {
    const pathToUse = (overridePath ?? targetPath).trim();
    if (!pathToUse) {
      setError('Enter an absolute file path, browse local samples, or drop a file to inspect.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await runCommand<AnalysisReport>('analyze', {
        path: pathToUse,
        owner,
        noHashes,
        noMetadata,
        noDetection,
      });
      onResponse(res);
      onHistoryMutated();
      if (!res.hasReport) {
        setError(res.error || res.stderr.join('\n') || `Command exited with code ${res.exitCode}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis request failed');
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = async (file: File | undefined) => {
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const staged = await stageUploadedFile(file);
      onTargetPathChange(staged.path);
      await executeAnalyze(staged.path);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload staging failed');
    } finally {
      setUploading(false);
    }
  };

  const handleLoadSample = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await loadSampleReport<AnalysisReport>('analyze');
      onResponse(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load sample report');
    } finally {
      setLoading(false);
    }
  };

  const fileResult = response?.data?.results?.[0] || null;

  return (
    <div className="space-y-5">
      {/* Control Panel */}
      <div className="glass-panel rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-[#2b113d]">Single File Forensic Analysis (`analyze`)</h2>
            <p className="text-xs text-[#6c4b87]">
              Read-only file identification, cryptographic digests, format inspection, metadata, and explainable indicators.
            </p>
          </div>
          <button
            type="button"
            onClick={handleLoadSample}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc]/80 px-3 py-1.5 text-xs text-[#3c1e52] transition hover:border-pink-500/40"
          >
            <FileJson className="h-3.5 w-3.5 text-[#b83280]" />
            Load Sample Report
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            executeAnalyze();
          }}
          className="flex flex-col gap-2.5 sm:flex-row"
        >
          <div className="relative flex-1">
            <input
              type="text"
              value={targetPath}
              onChange={(e) => onTargetPathChange(e.target.value)}
              placeholder="C:\Users\...\samples\demo_case\evidence\receipt_scan.jpg"
              className="w-full rounded-lg border border-[#7c5699]/90 bg-[#fffafe] px-3.5 py-2.5 font-mono text-xs text-[#2f1542] placeholder-[#9676ad] focus:border-pink-500 focus:outline-none focus:ring-1 focus:ring-pink-500/40"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setPickerOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc]/80 px-3.5 py-2.5 text-xs font-medium text-[#3c1e52] transition hover:border-pink-500/40"
            >
              <FolderOpen className="h-4 w-4 text-[#b83280]" />
              Browse
            </button>
            <button
              type="button"
              disabled={uploading}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc]/80 px-3.5 py-2.5 text-xs font-medium text-[#3c1e52] transition hover:border-pink-500/40"
            >
              {uploading ? <Loader2 className="h-4 w-4 animate-spin text-[#b83280]" /> : <Upload className="h-4 w-4 text-[#b83280]" />}
              Upload Copy
            </button>
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                handleFileUpload(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
            <button
              type="submit"
              disabled={loading}
              className="btn-primary-glow inline-flex items-center gap-1.5 rounded-xl px-4 py-2.5 text-xs font-bold disabled:opacity-50"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              Analyze File
            </button>
          </div>
        </form>

        {/* CLI flag toggles */}
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-[#c8a9de]/80 pt-3 text-xs text-[#52326b]">
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input type="checkbox" checked={owner} onChange={(e) => setOwner(e.target.checked)} className="accent-pink-500" />
            <span>Resolve owner (<code className="text-[#6c4b87]">--owner</code>)</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input type="checkbox" checked={noHashes} onChange={(e) => setNoHashes(e.target.checked)} className="accent-pink-500" />
            <span>Skip hashing (<code className="text-[#6c4b87]">--no-hashes</code>)</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input type="checkbox" checked={noMetadata} onChange={(e) => setNoMetadata(e.target.checked)} className="accent-pink-500" />
            <span>Skip metadata (<code className="text-[#6c4b87]">--no-metadata</code>)</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input type="checkbox" checked={noDetection} onChange={(e) => setNoDetection(e.target.checked)} className="accent-pink-500" />
            <span>Skip rules (<code className="text-[#6c4b87]">--no-detection</code>)</span>
          </label>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-[#ffdce8] p-4 text-xs text-[#7a1638]">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div className="whitespace-pre-wrap font-mono">{error}</div>
        </div>
      )}

      <CommandAuditBar response={response} filename={`analyze-${fileResult?.name || 'report'}.json`} />

      {fileResult ? (
        <>
          <ForensicDisclaimerBanner text={response?.data?.disclaimer?.statement} />
          <FileDossierPanel
            file={fileResult}
            onLaunchDeepDive={onLaunchDeepDive}
            onLaunchIntegrity={onLaunchIntegrity}
          />
        </>
      ) : (
        !loading && (
          <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-[#c8a9de] bg-[#faf0fb] px-6 py-16 text-center">
            <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-[#c8a9de] bg-[#fff9fd] text-[#b83280]">
              <FileSearch className="h-6 w-6" />
            </div>
            <h3 className="text-sm font-semibold text-[#3c1e52]">No File Analysed Yet</h3>
            <p className="mt-1 max-w-md text-xs text-[#6c4b87]">
              Pick a file from the bundled Demo Case evidence, enter any Windows file path, or upload a staged read-only copy to view its complete forensic dossier.
            </p>
          </div>
        )
      )}

      <PathPickerModal
        open={pickerOpen}
        mode="file"
        engineStatus={engineStatus}
        onSelect={(p) => {
          onTargetPathChange(p);
          executeAnalyze(p);
        }}
        onClose={() => setPickerOpen(false)}
      />
    </div>
  );
}
