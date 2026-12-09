import React, { useState } from 'react';
import {
  ShieldCheck,
  FileCheck2,
  Link2,
  Clock,
  FolderOpen,
  Play,
  Loader2,
  AlertCircle,
  CheckCircle2,
  XCircle,
  Plus,
} from 'lucide-react';
import { formatBytes, formatUtc, runCommand } from '../api/client';
import type {
  CommandResponse,
  CustodyVerifyReport,
  EngineStatus,
  IntegrityTab,
  ManifestReport,
  TimelineReport,
  VerifyReport,
} from '../types/meowsec';
import { CommandAuditBar } from '../components/CommandDrawer';
import { PathPickerModal } from '../components/PathPickerModal';
import { CopyableCode, StatusPill } from '../components/StatusBadges';

interface IntegrityViewProps {
  engineStatus: EngineStatus | null;
  activeTab: IntegrityTab;
  onTabChange: (tab: IntegrityTab) => void;
  targetPath: string;
  onTargetPathChange: (p: string) => void;
}

export function IntegrityView({
  engineStatus,
  activeTab,
  onTabChange,
  targetPath,
  onTargetPathChange,
}: IntegrityViewProps) {
  const defaultCaseDir = engineStatus?.caseDir || '';
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pickerField, setPickerField] = useState<null | 'target' | 'manifest' | 'ledger' | 'evidence'>(null);

  // Manifest fields
  const [actor, setActor] = useState('examiner');
  const [manifestOutPath, setManifestOutPath] = useState(
    defaultCaseDir ? `${defaultCaseDir}\\evidence.manifest.json` : '',
  );
  const [ledgerPath, setLedgerPath] = useState(defaultCaseDir ? `${defaultCaseDir}\\custody.jsonl` : '');
  const [manifestRes, setManifestRes] = useState<CommandResponse<ManifestReport> | null>(null);

  // Verify fields
  const [verifyManifestPath, setVerifyManifestPath] = useState(
    defaultCaseDir ? `${defaultCaseDir}\\evidence.manifest.json` : '',
  );
  const [verifyEvidencePath, setVerifyEvidencePath] = useState('');
  const [expectHash, setExpectHash] = useState('');
  const [verifyRes, setVerifyRes] = useState<CommandResponse<VerifyReport> | null>(null);

  // Custody fields
  const [custodyEventType, setCustodyEventType] = useState('examined');
  const [custodyEvidenceId, setCustodyEvidenceId] = useState('');
  const [custodyOperation, setCustodyOperation] = useState('read-only forensic triage');
  const [custodyNote, setCustodyNote] = useState('');
  const [custodyRes, setCustodyRes] = useState<CommandResponse<CustodyVerifyReport> | null>(null);

  // Timeline
  const [timelineRes, setTimelineRes] = useState<CommandResponse<TimelineReport> | null>(null);

  const runManifest = async () => {
    if (!targetPath.trim()) return setError('Select an evidence file to register.');
    setLoading(true);
    setError(null);
    try {
      const res = await runCommand<ManifestReport>('manifest', {
        path: targetPath.trim(),
        actor,
        outputPath: manifestOutPath.trim() || undefined,
        ledgerPath: ledgerPath.trim() || undefined,
      });
      setManifestRes(res);
      if (res.data?.registration?.evidence_id) {
        setCustodyEvidenceId(res.data.registration.evidence_id);
        if (manifestOutPath.trim()) setVerifyManifestPath(manifestOutPath.trim());
      }
      if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Manifest creation failed');
    } finally {
      setLoading(false);
    }
  };

  const runVerify = async () => {
    if (!verifyManifestPath.trim()) return setError('Provide a manifest JSON path to verify.');
    setLoading(true);
    setError(null);
    try {
      const res = await runCommand<VerifyReport>('verify', {
        manifestPath: verifyManifestPath.trim(),
        evidencePath: verifyEvidencePath.trim() || undefined,
        ledgerPath: ledgerPath.trim() || undefined,
        expectHash: expectHash.trim() || undefined,
      });
      setVerifyRes(res);
      if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setLoading(false);
    }
  };

  const runCustodyVerify = async () => {
    if (!ledgerPath.trim()) return setError('Provide a custody ledger (.jsonl) path.');
    setLoading(true);
    setError(null);
    try {
      const res = await runCommand<CustodyVerifyReport>('custody-verify', {
        ledgerPath: ledgerPath.trim(),
        expectHash: expectHash.trim() || undefined,
      });
      setCustodyRes(res);
      if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Custody verification failed');
    } finally {
      setLoading(false);
    }
  };

  const runCustodyAppend = async () => {
    if (!ledgerPath.trim() || !custodyEventType.trim()) {
      return setError('Provide ledger path and event category.');
    }
    setLoading(true);
    setError(null);
    try {
      const res = await runCommand('custody', {
        ledgerPath: ledgerPath.trim(),
        event: custodyEventType.trim(),
        evidenceIds: custodyEvidenceId.trim() ? [custodyEvidenceId.trim()] : [],
        actor,
        operation: custodyOperation,
        outcome: 'success',
        note: custodyNote,
      });
      if (res.exitCode !== 0) {
        setError(res.error || res.stderr.join('\n') || `Custody append failed (exit ${res.exitCode})`);
      }
      await runCustodyVerify();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Custody append failed');
    } finally {
      setLoading(false);
    }
  };

  const runTimeline = async (overridePath?: string) => {
    const p = (overridePath ?? targetPath).trim();
    if (!p) return setError('Select a file to inspect its MACB timeline.');
    setLoading(true);
    setError(null);
    try {
      const res = await runCommand<TimelineReport>('timeline', { path: p });
      setTimelineRes(res);
      if (!res.hasReport) setError(res.error || res.stderr.join('\n'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Timeline inspection failed');
    } finally {
      setLoading(false);
    }
  };

  const activeResponse: CommandResponse<unknown> | null =
    activeTab === 'manifest'
      ? manifestRes
      : activeTab === 'verify'
      ? verifyRes
      : activeTab === 'custody'
      ? custodyRes
      : timelineRes;

  return (
    <div className="space-y-5">
      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap gap-2">
        {[
          { id: 'manifest' as const, label: 'Evidence Manifest', Icon: FileCheck2 },
          { id: 'verify' as const, label: 'Verify Integrity', Icon: ShieldCheck },
          { id: 'custody' as const, label: 'Chain of Custody', Icon: Link2 },
          { id: 'timeline' as const, label: 'MACB Timeline', Icon: Clock },
        ].map(({ id, label, Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => {
              setError(null);
              onTabChange(id);
            }}
            className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
              activeTab === id
                ? 'border-emerald-500/40 bg-[#cef5e3] text-[#14573a]'
                : 'border-[#c8a9de] bg-[#fff9fd] text-[#6c4b87] hover:border-[#7c5699] hover:text-[#3c1e52]'
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-[#ffdce8] p-4 text-xs text-[#7a1638]">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div className="whitespace-pre-wrap font-mono">{error}</div>
        </div>
      )}

      {/* MANIFEST TAB */}
      {activeTab === 'manifest' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-[#2b113d]">Register Evidence Manifest (`manifest`)</h3>
              <p className="text-xs text-[#6c4b87]">
                Records cryptographic SHA-256/MD5 digests, content identity, and MACB timestamps without modifying the file.
              </p>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="md:col-span-2">
                <label className="mb-1 block text-xs text-[#6c4b87]">Evidence File Path</label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={targetPath}
                    onChange={(e) => onTargetPathChange(e.target.value)}
                    placeholder="C:\...\memory_slice.bin"
                    className="flex-1 rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                  />
                  <button
                    type="button"
                    onClick={() => setPickerField('target')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc] px-3 py-2 text-xs text-[#3c1e52]"
                  >
                    <FolderOpen className="h-4 w-4 text-[#b83280]" /> Browse
                  </button>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[#6c4b87]">Examiner / Actor (`--actor`)</label>
                <input
                  type="text"
                  value={actor}
                  onChange={(e) => setActor(e.target.value)}
                  className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[#6c4b87]">Save Manifest JSON (`--output`)</label>
                <input
                  type="text"
                  value={manifestOutPath}
                  onChange={(e) => setManifestOutPath(e.target.value)}
                  className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                />
              </div>
              <div className="md:col-span-2">
                <label className="mb-1 block text-xs text-[#6c4b87]">Also Append Registration to Custody Ledger (`--ledger`, optional)</label>
                <input
                  type="text"
                  value={ledgerPath}
                  onChange={(e) => setLedgerPath(e.target.value)}
                  className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                />
              </div>
            </div>
            <button
              type="button"
              disabled={loading}
              onClick={runManifest}
              className="inline-flex items-center gap-2 rounded-lg bg-[#7be3b5] px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-[#62d6a3] disabled:opacity-50"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileCheck2 className="h-4 w-4" />}
              Create Evidence Manifest
            </button>
          </div>

          {manifestRes?.data && (
            <div className="rounded-xl border border-emerald-500/30 bg-[#fff9fd] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-5 w-5 text-[#1d7851]" />
                  <h4 className="text-sm font-semibold text-[#2b113d]">Manifest Registered</h4>
                  <span className="rounded bg-[#cef5e3] border border-emerald-500/30 px-2 py-0.5 font-mono text-xs text-[#14573a]">
                    {manifestRes.data.registration.evidence_id}
                  </span>
                </div>
                <span className="font-mono text-xs text-[#6c4b87]">{formatUtc(manifestRes.data.registration.registered_utc)}</span>
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                <div className="space-y-1.5 rounded-lg border border-[#c8a9de] bg-[#f5e6fa] p-3">
                  <div className="text-[#7c5a99]">Evidence File</div>
                  <div className="font-mono text-[#3c1e52] break-all">{manifestRes.data.evidence.original_path}</div>
                  <div className="text-[#6c4b87]">
                    {formatBytes(manifestRes.data.evidence.size_bytes)} · {manifestRes.data.evidence.type.description} ({manifestRes.data.evidence.type.mime_type})
                  </div>
                </div>
                <div className="space-y-2 rounded-lg border border-[#c8a9de] bg-[#f5e6fa] p-3">
                  <CopyableCode value={manifestRes.data.evidence.hashes.sha256} label="SHA-256" truncate />
                  <CopyableCode value={manifestRes.data.evidence.hashes.md5} label="MD5" truncate />
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* VERIFY TAB */}
      {activeTab === 'verify' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-[#2b113d]">Verify Evidence Integrity (`verify`)</h3>
              <p className="text-xs text-[#6c4b87]">
                Compares evidence bytes against a registered manifest and optional custody checkpoint. Exit code 6 indicates a detected discrepancy.
              </p>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-[#6c4b87]">Manifest File (`--manifest`, required)</label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={verifyManifestPath}
                    onChange={(e) => setVerifyManifestPath(e.target.value)}
                    className="flex-1 rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                  />
                  <button
                    type="button"
                    onClick={() => setPickerField('manifest')}
                    className="rounded-lg border border-[#7c5699] bg-[#f4e4fc] px-2.5 text-xs text-[#3c1e52]"
                  >
                    Browse
                  </button>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[#6c4b87]">Override Evidence Path (`--evidence`, optional if moved)</label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={verifyEvidencePath}
                    onChange={(e) => setVerifyEvidencePath(e.target.value)}
                    placeholder="Leave empty to use recorded path in manifest"
                    className="flex-1 rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                  />
                  <button
                    type="button"
                    onClick={() => setPickerField('evidence')}
                    className="rounded-lg border border-[#7c5699] bg-[#f4e4fc] px-2.5 text-xs text-[#3c1e52]"
                  >
                    Browse
                  </button>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[#6c4b87]">Custody Ledger (`--ledger`, optional)</label>
                <input
                  type="text"
                  value={ledgerPath}
                  onChange={(e) => setLedgerPath(e.target.value)}
                  className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[#6c4b87]">Expected Head Checkpoint (`--expect-hash`, optional)</label>
                <input
                  type="text"
                  value={expectHash}
                  onChange={(e) => setExpectHash(e.target.value)}
                  placeholder="64-hex SHA-256 checkpoint"
                  className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                />
              </div>
            </div>
            <button
              type="button"
              disabled={loading}
              onClick={runVerify}
              className="inline-flex items-center gap-2 rounded-lg bg-[#f699c9] px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-[#ee82bb] disabled:opacity-50"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              Run Integrity Verification
            </button>
          </div>

          {verifyRes?.data && (
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <StatusPill status={verifyRes.data.status} />
                  <span className="font-mono text-xs text-[#52326b]">{verifyRes.data.evidence.evidence_id}</span>
                </div>
                <span className="font-mono text-xs text-[#6c4b87]">{verifyRes.data.evidence.checked_path}</span>
              </div>
              <div className="space-y-2">
                {verifyRes.data.checks.map((chk, idx) => (
                  <div key={idx} className="flex items-center justify-between gap-3 rounded-lg border border-[#c8a9de] bg-[#f5e6fa] px-3.5 py-2.5 text-xs">
                    <div className="flex items-center gap-2.5">
                      {chk.status === 'passed' ? (
                        <CheckCircle2 className="h-4 w-4 text-[#1d7851] shrink-0" />
                      ) : (
                        <XCircle className="h-4 w-4 text-rose-400 shrink-0" />
                      )}
                      <span className="font-mono font-semibold text-[#3c1e52]">{chk.id}</span>
                      <span className="text-[#52326b]">{chk.detail}</span>
                    </div>
                    <StatusPill status={chk.status} />
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* CUSTODY TAB */}
      {activeTab === 'custody' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-5 space-y-3">
              <h3 className="text-sm font-semibold text-[#2b113d]">Verify Chain of Custody (`custody-verify`)</h3>
              <div>
                <label className="mb-1 block text-xs text-[#6c4b87]">Ledger File (.jsonl)</label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={ledgerPath}
                    onChange={(e) => setLedgerPath(e.target.value)}
                    className="flex-1 rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                  />
                  <button
                    type="button"
                    onClick={() => setPickerField('ledger')}
                    className="rounded-lg border border-[#7c5699] bg-[#f4e4fc] px-2.5 text-xs text-[#3c1e52]"
                  >
                    Browse
                  </button>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[#6c4b87]">Expected Head Hash (optional checkpoint)</label>
                <input
                  type="text"
                  value={expectHash}
                  onChange={(e) => setExpectHash(e.target.value)}
                  className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                />
              </div>
              <button
                type="button"
                disabled={loading}
                onClick={runCustodyVerify}
                className="inline-flex items-center gap-2 rounded-lg bg-[#f699c9] px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-[#ee82bb]"
              >
                <Link2 className="h-3.5 w-3.5" />
                Verify Ledger Chain
              </button>
            </div>

            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-5 space-y-3">
              <h3 className="text-sm font-semibold text-[#2b113d]">Append Custody Event (`custody`)</h3>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="mb-1 block text-xs text-[#6c4b87]">Event Category</label>
                  <select
                    value={custodyEventType}
                    onChange={(e) => setCustodyEventType(e.target.value)}
                    className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-2.5 py-2 text-xs text-[#2f1542]"
                  >
                    <option value="registered">registered</option>
                    <option value="collected">collected</option>
                    <option value="examined">examined</option>
                    <option value="transferred">transferred</option>
                    <option value="verified">verified</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-[#6c4b87]">Evidence ID</label>
                  <input
                    type="text"
                    value={custodyEvidenceId}
                    onChange={(e) => setCustodyEvidenceId(e.target.value)}
                    placeholder="EV-..."
                    className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 font-mono text-xs text-[#2f1542]"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="mb-1 block text-xs text-[#6c4b87]">Operation</label>
                  <input
                    type="text"
                    value={custodyOperation}
                    onChange={(e) => setCustodyOperation(e.target.value)}
                    className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 text-xs text-[#2f1542]"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-[#6c4b87]">Note</label>
                  <input
                    type="text"
                    value={custodyNote}
                    onChange={(e) => setCustodyNote(e.target.value)}
                    placeholder="Optional examiner note"
                    className="w-full rounded-lg border border-[#7c5699] bg-[#fffafe] px-3 py-2 text-xs text-[#2f1542]"
                  />
                </div>
              </div>
              <button
                type="button"
                disabled={loading}
                onClick={runCustodyAppend}
                className="inline-flex items-center gap-2 rounded-lg bg-[#7be3b5] px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-[#62d6a3]"
              >
                <Plus className="h-3.5 w-3.5" />
                Append Hash-Chained Event
              </button>
            </div>
          </div>

          {custodyRes?.data?.custody_chain && (
            <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <StatusPill status={custodyRes.data.custody_chain.status} />
                  <span className="text-sm font-medium text-[#2f1542]">{custodyRes.data.custody_chain.message}</span>
                </div>
                {custodyRes.data.custody_chain.head_hash && (
                  <CopyableCode value={custodyRes.data.custody_chain.head_hash} label="Head" truncate />
                )}
              </div>

              {custodyRes.data.custody_chain.problems.length > 0 && (
                <div className="rounded-lg border border-rose-500/35 bg-[#ffdce8] p-3 text-xs text-[#7a1638] space-y-1">
                  {custodyRes.data.custody_chain.problems.map((p, i) => (
                    <div key={i} className="font-mono">• {p}</div>
                  ))}
                </div>
              )}

              {custodyRes.data.custody_chain.events && custodyRes.data.custody_chain.events.length > 0 && (
                <div className="space-y-2">
                  {custodyRes.data.custody_chain.events.map((ev) => (
                    <div key={ev.event_id} className="rounded-lg border border-[#c8a9de] bg-[#f5e6fa] p-3.5 text-xs space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-[#ffd8ee] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#a82673]">
                            #{ev.sequence}
                          </span>
                          <span className="rounded bg-[#f4e4fc] px-2 py-0.5 font-mono text-[11px] text-[#3c1e52]">
                            {ev.event_category}
                          </span>
                          <span className="font-medium text-[#2f1542]">{ev.operation}</span>
                        </div>
                        <span className="font-mono text-[11px] text-[#6c4b87]">{formatUtc(ev.event_utc)} · {ev.actor}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <CopyableCode value={ev.event_hash} label="Hash" truncate />
                        {ev.evidence_ids.length > 0 && (
                          <span className="font-mono text-[11px] text-[#186947]">
                            Evidence: {ev.evidence_ids.join(', ')}
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TIMELINE TAB */}
      {activeTab === 'timeline' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-[#c8a9de] bg-[#fff9fd] p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-[#2b113d]">Windows MACB Forensic Timeline (`timeline`)</h3>
              <p className="text-xs text-[#6c4b87]">
                Inspects NTFS Modified, Accessed, MFT Change (`ctime`), and Birth (`btime`) timestamps with explicit reliability confidence.
              </p>
            </div>
            <div className="flex flex-col gap-2.5 sm:flex-row">
              <input
                type="text"
                value={targetPath}
                onChange={(e) => onTargetPathChange(e.target.value)}
                placeholder="Select any evidence file..."
                className="flex-1 rounded-lg border border-[#7c5699] bg-[#fffafe] px-3.5 py-2.5 font-mono text-xs text-[#2f1542]"
              />
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setPickerField('target')}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699] bg-[#f4e4fc] px-3.5 py-2.5 text-xs text-[#3c1e52]"
                >
                  <FolderOpen className="h-4 w-4 text-[#b83280]" /> Browse
                </button>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => runTimeline()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#f699c9] px-4 py-2.5 text-xs font-semibold text-slate-950 hover:bg-[#ee82bb]"
                >
                  {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                  Inspect Timeline
                </button>
              </div>
            </div>
          </div>

          {timelineRes?.data?.timeline && (
            <div className="glass-panel rounded-2xl p-5 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs">
                  <span className="rounded-lg bg-[#ffd8ee] border border-pink-500/30 px-2.5 py-1 font-mono text-[#962266]">
                    FS: {timelineRes.data.timeline.file_system}
                  </span>
                  <span className="rounded-lg bg-[#f4e4fc]/90 px-2.5 py-1 font-mono text-[#52326b]">
                    UTC Native: {String(timelineRes.data.timeline.timestamps_are_utc)}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-[#6c4b87]">Chronological MACB Track</span>
              </div>

              {/* Chronological Visual Track */}
              {(() => {
                const ordered = [...timelineRes.data.timeline.entries]
                  .filter((e) => e.available && e.utc)
                  .sort((a, b) => new Date(a.utc!).getTime() - new Date(b.utc!).getTime());
                return (
                  <div className="well-recessed relative overflow-x-auto rounded-xl px-5 py-4">
                    <div className="relative flex min-w-[520px] items-center justify-between">
                      <div className="pointer-events-none absolute top-3.5 right-6 left-6 h-[2px] bg-gradient-to-r from-pink-500/40 via-emerald-400/50 to-amber-400/40" />
                      {ordered.map((e) => {
                        const dotCls =
                          e.confidence === 'high'
                            ? 'bg-emerald-400 shadow-[0_0_10px_#34d399]'
                            : e.confidence === 'medium'
                            ? 'bg-amber-400 shadow-[0_0_10px_#fbbf24]'
                            : 'bg-rose-400 shadow-[0_0_10px_#fb7185]';
                        return (
                          <div key={e.kind} className="relative z-10 flex flex-col items-center text-center">
                            <div className="flex h-7 w-7 items-center justify-center rounded-full border border-[#7c5699] bg-[#080d17]">
                              <span className={`h-2.5 w-2.5 rounded-full ${dotCls}`} />
                            </div>
                            <span className="mt-2 rounded bg-[#f4e4fc]/90 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-[#962266]">
                              {e.kind}
                            </span>
                            <span className="mt-1 font-mono text-[10px] text-[#52326b]">
                              {formatUtc(e.utc).split(' ')[0]}
                            </span>
                            <span className="font-mono text-[10px] text-[#7c5a99]">
                              {formatUtc(e.utc).split(' ')[1]}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })()}

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {timelineRes.data.timeline.entries.map((entry) => (
                  <div key={entry.kind} className="well-recessed rounded-xl p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="rounded-md border border-pink-500/30 bg-[#ffe8f6] px-2 py-0.5 font-mono text-xs font-bold uppercase text-[#a82673]">
                          {entry.kind}
                        </span>
                        <span className="font-display text-sm font-semibold text-[#2b113d]">{entry.label}</span>
                      </div>
                      <span
                        className={`rounded-full px-2.5 py-0.5 font-mono text-[10px] uppercase ${
                          entry.confidence === 'high'
                            ? 'bg-[#cef5e3] text-[#186947] border border-emerald-500/30'
                            : entry.confidence === 'medium'
                            ? 'bg-amber-500/15 text-[#824c0c] border border-amber-500/30'
                            : 'bg-rose-500/15 text-[#8c1a40] border border-rose-500/30'
                        }`}
                      >
                        {entry.confidence} confidence
                      </span>
                    </div>
                    <div className="font-mono text-sm font-semibold text-[#2b113d]">{formatUtc(entry.utc)}</div>
                    <div className="font-mono text-[11px] text-[#6c4b87]">
                      Local: {entry.local_time} ({entry.utc_offset} · {entry.timezone})
                    </div>
                    <p className="text-xs text-[#52326b]">{entry.semantics}</p>
                    <div className="border-t border-[#c8a9de]/80 pt-2 text-[11px] text-[#7c5a99]">
                      <div>Source: <code>{entry.source}</code></div>
                      <div className="mt-0.5 text-[#6c4b87]">{entry.note}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      <CommandAuditBar response={activeResponse} filename={`meowsec-${activeTab}.json`} />

      <PathPickerModal
        open={pickerField !== null}
        mode="file"
        engineStatus={engineStatus}
        onSelect={(p) => {
          if (pickerField === 'target') {
            onTargetPathChange(p);
            if (activeTab === 'timeline') runTimeline(p);
          } else if (pickerField === 'manifest') setVerifyManifestPath(p);
          else if (pickerField === 'ledger') setLedgerPath(p);
          else if (pickerField === 'evidence') setVerifyEvidencePath(p);
        }}
        onClose={() => setPickerField(null)}
      />
    </div>
  );
}
