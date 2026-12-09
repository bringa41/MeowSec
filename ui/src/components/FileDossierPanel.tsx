import React from 'react';
import {
  AlertTriangle,
  Archive,
  Clock,
  Cpu,
  FileCode2,
  FileText,
  Film,
  Fingerprint,
  Layers,
  Lock,
  Scissors,
  Shield,
  Tag,
  Activity,
} from 'lucide-react';
import { formatBytes, formatUtc } from '../api/client';
import type { ArchiveEntry, DeepDiveTab, FileResult, IntegrityTab } from '../types/meowsec';
import { CopyableCode, HexSignatureStrip, SeverityBadge, StatusPill, VerdictBadge } from './StatusBadges';

interface FileDossierPanelProps {
  file: FileResult;
  onLaunchDeepDive?: (tab: DeepDiveTab, filePath: string) => void;
  onLaunchIntegrity?: (tab: IntegrityTab, filePath: string) => void;
}

const SEVERITY_BORDER: Record<string, string> = {
  critical: 'border-l-rose-500',
  high: 'border-l-orange-400',
  medium: 'border-l-amber-400',
  low: 'border-l-purple-400',
  info: 'border-l-slate-500',
};

export function FileDossierPanel({ file, onLaunchDeepDive, onLaunchIntegrity }: FileDossierPanelProps) {
  const metadataEntries = Object.entries(file.metadata?.fields || {});
  const fe = file.format_extraction;

  return (
    <div className="space-y-5">
      {/* Header Banner */}
      <div className="glass-panel relative overflow-hidden rounded-2xl p-5">
        <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-pink-400/45 to-transparent" />
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-display truncate text-lg font-bold text-[#2b113d]">{file.name}</h3>
              <StatusPill status={file.status} />
              <VerdictBadge verdict={file.verdict} />
              <span
                className="rounded-full border border-[#7c5699]/80 bg-[#f4e4fc]/70 px-2.5 py-0.5 font-mono text-[10px] text-[#6c4b87]"
                title="Analysis does not verify integrity; run Verify against a manifest to confirm integrity."
              >
                Integrity: Unverified
              </span>
            </div>
            <p className="break-all font-mono text-xs text-[#6c4b87]">{file.path}</p>
            {file.status_message && <p className="text-xs text-[#824c0c]">Status note: {file.status_message}</p>}
          </div>

          <div className="flex flex-wrap gap-1.5">
            {onLaunchDeepDive && (
              <>
                <button
                  type="button"
                  onClick={() => onLaunchDeepDive('strings', file.path)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699]/80 bg-[#f4e4fc]/75 px-2.5 py-1.5 text-xs font-medium text-[#3c1e52] transition hover:border-pink-500/45 hover:text-[#962266]"
                >
                  <FileCode2 className="h-3.5 w-3.5 text-[#b83280]" />
                  Strings
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchDeepDive('entropy', file.path)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699]/80 bg-[#f4e4fc]/75 px-2.5 py-1.5 text-xs font-medium text-[#3c1e52] transition hover:border-pink-500/45 hover:text-[#962266]"
                >
                  <Activity className="h-3.5 w-3.5 text-[#b83280]" />
                  Entropy
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchDeepDive('pe', file.path)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699]/80 bg-[#f4e4fc]/75 px-2.5 py-1.5 text-xs font-medium text-[#3c1e52] transition hover:border-pink-500/45 hover:text-[#962266]"
                >
                  <Cpu className="h-3.5 w-3.5 text-[#b83280]" />
                  PE
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchDeepDive('carve', file.path)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699]/80 bg-[#f4e4fc]/75 px-2.5 py-1.5 text-xs font-medium text-[#3c1e52] transition hover:border-pink-500/45 hover:text-[#962266]"
                >
                  <Scissors className="h-3.5 w-3.5 text-[#b83280]" />
                  Carve
                </button>
              </>
            )}
            {onLaunchIntegrity && (
              <>
                <button
                  type="button"
                  onClick={() => onLaunchIntegrity('timeline', file.path)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699]/80 bg-[#f4e4fc]/75 px-2.5 py-1.5 text-xs font-medium text-[#3c1e52] transition hover:border-emerald-500/45 hover:text-[#14573a]"
                >
                  <Clock className="h-3.5 w-3.5 text-[#1d7851]" />
                  Timeline
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchIntegrity('manifest', file.path)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#7c5699]/80 bg-[#f4e4fc]/75 px-2.5 py-1.5 text-xs font-medium text-[#3c1e52] transition hover:border-emerald-500/45 hover:text-[#14573a]"
                >
                  <Shield className="h-3.5 w-3.5 text-[#1d7851]" />
                  Manifest
                </button>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Extension Mismatch Callout */}
      {file.extension_mismatch?.mismatched && (
        <div className="flex items-start gap-3 rounded-xl border border-orange-500/40 border-l-2 border-l-orange-400 bg-gradient-to-r from-orange-950/35 to-orange-950/10 p-4">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-orange-400" />
          <div className="space-y-1 text-xs">
            <div className="font-display font-semibold text-[#7d360d]">
              Extension vs. Content Mismatch (.{file.extension_mismatch.declared_extension} ≠ {file.extension_mismatch.detected_type_id})
            </div>
            <p className="leading-relaxed text-[#783810]">{file.extension_mismatch.explanation}</p>
          </div>
        </div>
      )}

      {/* Identity + Hashes */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="glass-panel rounded-2xl p-4.5 space-y-3.5">
          <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#6c4b87]">
            <Layers className="h-4 w-4 text-[#b83280]" />
            Content Identification & Magic Bytes
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div>
              <dt className="text-[11px] text-[#7c5a99]">Detected Type</dt>
              <dd className="mt-0.5 font-medium text-[#2f1542]">
                {file.type.description} <span className="font-mono text-[#a82673]">({file.type.id})</span>
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-[#7c5a99]">MIME Type</dt>
              <dd className="mt-0.5 font-mono text-[#3c1e52]">{file.type.mime || '—'}</dd>
            </div>
            <div>
              <dt className="text-[11px] text-[#7c5a99]">Source & Confidence</dt>
              <dd className="mt-0.5 font-mono text-[#3c1e52]">
                {file.type.source} · <span className="text-[#a82673]">{file.type.confidence}</span>
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-[#7c5a99]">Size / Scan Time</dt>
              <dd className="mt-0.5 font-mono text-[#3c1e52]">
                {formatBytes(file.size_bytes)} ({file.size_bytes.toLocaleString()} B) · {file.duration_ms} ms
              </dd>
            </div>
            <div className="col-span-2">
              <dt className="mb-1.5 text-[11px] text-[#7c5a99]">Leading Magic Bytes (Hex + ASCII)</dt>
              <dd>
                <HexSignatureStrip hex={file.type.magic_hex} />
              </dd>
            </div>
          </dl>
        </div>

        <div className="glass-panel rounded-2xl p-4.5 space-y-3.5">
          <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#6c4b87]">
            <Fingerprint className="h-4 w-4 text-[#b83280]" />
            Cryptographic Digests & File System
          </div>
          <div className="space-y-2">
            <div>
              <span className="text-[11px] text-[#7c5a99]">SHA-256</span>
              <div className="mt-0.5">
                <CopyableCode value={file.hashes.computed ? file.hashes.sha256 : ''} />
              </div>
            </div>
            <div>
              <span className="text-[11px] text-[#7c5a99]">MD5</span>
              <div className="mt-0.5">
                <CopyableCode value={file.hashes.computed ? file.hashes.md5 : ''} />
              </div>
            </div>
          </div>
          <div className="grid grid-cols-3 gap-2 border-t border-[#c8a9de]/80 pt-3 text-[11px]">
            <div>
              <div className="text-[#7c5a99]">Created (UTC)</div>
              <div className="mt-0.5 font-mono text-[#52326b]">{formatUtc(file.timestamps?.created_utc)}</div>
            </div>
            <div>
              <div className="text-[#7c5a99]">Modified (UTC)</div>
              <div className="mt-0.5 font-mono text-[#52326b]">{formatUtc(file.timestamps?.modified_utc)}</div>
            </div>
            <div>
              <div className="text-[#7c5a99]">Accessed (UTC)</div>
              <div className="mt-0.5 font-mono text-[#52326b]">{formatUtc(file.timestamps?.accessed_utc)}</div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 pt-1">
            {(file.attributes?.list || []).map((attr) => (
              <span key={attr} className="rounded-md border border-[#7c5699]/70 bg-[#f4e4fc]/70 px-2 py-0.5 font-mono text-[10px] text-[#52326b]">
                {attr}
              </span>
            ))}
            {file.owner && (
              <span className="rounded-md bg-[#ffe0f1] border border-pink-500/25 px-2 py-0.5 font-mono text-[10px] text-[#962266]">
                Owner: {file.owner}
              </span>
            )}
            {file.alternate_data_streams?.length > 0 && (
              <span className="rounded-md bg-amber-950/60 border border-amber-500/35 px-2 py-0.5 font-mono text-[10px] text-[#73420a]">
                NTFS ADS: {file.alternate_data_streams.join(', ')}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Explainable Indicators */}
      <div className="glass-panel rounded-2xl p-4.5 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#6c4b87]">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
            Explainable Indicators ({file.findings?.length || 0})
          </div>
          <span className="text-[11px] text-[#7c5a99]">Sorted by severity · Human verification required</span>
        </div>

        {file.findings && file.findings.length > 0 ? (
          <div className="space-y-2.5">
            {file.findings.map((f, idx) => (
              <div
                key={`${f.rule_id}-${idx}`}
                className={`well-recessed rounded-xl border-l-2 ${SEVERITY_BORDER[f.severity] || 'border-l-slate-500'} p-3.5 space-y-2.5`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-xs font-semibold text-[#a82673]">{f.rule_id}</span>
                    <span className="font-display text-sm font-semibold text-[#2b113d]">{f.rule_name}</span>
                  </div>
                  <span className="rounded-md border border-[#c8a9de] bg-[#fff9fd] px-2 py-0.5 font-mono text-[10px] text-[#6c4b87]">
                    {f.source} · {f.category}
                  </span>
                </div>
                <p className="text-xs text-[#52326b]">{f.description}</p>
                <div className="grid grid-cols-1 gap-2 pt-0.5 text-xs md:grid-cols-2">
                  <div className="rounded-lg border border-[#c8a9de]/80 bg-[#fff8fc] p-2.5">
                    <div className="mb-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#7c5a99]">
                      Observed Evidence
                    </div>
                    <div className="break-all font-mono text-[11px] text-[#962266]/95">{f.evidence}</div>
                  </div>
                  <div className="rounded-lg border border-[#c8a9de]/80 bg-[#fff8fc] p-2.5">
                    <div className="mb-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#7c5a99]">
                      Forensic Rationale
                    </div>
                    <div className="text-[11px] leading-relaxed text-[#52326b]">{f.rationale}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="well-recessed rounded-xl p-4 text-xs text-[#6c4b87]">
            No heuristic or YARA indicators triggered on this file. Absence of findings never proves a file is safe.
          </div>
        )}
      </div>

      {/* Format Extraction (Schema 1.1) */}
      {fe && (
        <div className="glass-panel rounded-2xl p-4.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#6c4b87]">
              {fe.engine === 'libarchive' ? (
                <Archive className="h-4 w-4 text-[#b83280]" />
              ) : fe.engine === 'mediainfo' ? (
                <Film className="h-4 w-4 text-[#b83280]" />
              ) : (
                <FileText className="h-4 w-4 text-[#b83280]" />
              )}
              Format Extraction · <span className="text-[#a82673]">{fe.engine}</span>
              {fe.engine_version && <span className="text-[#7c5a99]">v{fe.engine_version}</span>}
            </div>
            <StatusPill status={fe.status} />
          </div>

          {fe.errors?.length > 0 && (
            <div className="rounded-xl border border-orange-500/35 bg-[#ffe6d6] p-3 text-xs text-[#7d360d]">
              {fe.errors.join(' · ')}
            </div>
          )}

          {fe.engine === 'libarchive' && fe.result && (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-3 text-xs text-[#52326b]">
                <span>Format: <strong className="text-[#2b113d]">{String(fe.result.archive_format || '—')}</strong></span>
                <span>Compression: <strong className="font-mono text-[#a82673]">{String(fe.result.compression_filter || '—')}</strong></span>
                <span>Entries: <strong className="font-mono text-[#2b113d]">{String(fe.result.entry_count ?? 0)}</strong></span>
                {Boolean(fe.result.entries_truncated) && (
                  <span className="text-[#824c0c]">(Truncated at 1000 entries)</span>
                )}
              </div>
              <div className="overflow-x-auto rounded-xl border border-[#c8a9de]/90">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#f3e3f9] font-mono text-[10px] uppercase tracking-wider text-[#6c4b87]">
                    <tr>
                      <th className="px-3.5 py-2.5">Archive Entry Path</th>
                      <th className="px-3.5 py-2.5">Type</th>
                      <th className="px-3.5 py-2.5">Size</th>
                      <th className="px-3.5 py-2.5">Security Flags</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e2cdef]/70 font-mono">
                    {((fe.result.entries as ArchiveEntry[]) || []).map((entry, idx) => (
                      <tr key={idx} className={entry.flags?.traversal_path ? 'bg-[#ffdce8]' : 'hover:bg-[#f4e4fc]/40'}>
                        <td className="px-3.5 py-2.5 text-[#3c1e52]">{entry.path}</td>
                        <td className="px-3.5 py-2.5 text-[#6c4b87]">{entry.file_type}</td>
                        <td className="px-3.5 py-2.5 text-[#52326b]">{formatBytes(entry.size_bytes)}</td>
                        <td className="px-3.5 py-2.5">
                          <div className="flex flex-wrap gap-1">
                            {entry.flags?.traversal_path && (
                              <span className="rounded bg-rose-500/20 border border-rose-500/45 px-1.5 py-0.5 text-[10px] font-semibold text-[#7a1638]">
                                TRAVERSAL_PATH
                              </span>
                            )}
                            {entry.flags?.absolute_path && (
                              <span className="rounded bg-orange-500/20 border border-orange-500/45 px-1.5 py-0.5 text-[10px] font-semibold text-[#7d360d]">
                                ABSOLUTE_PATH
                              </span>
                            )}
                            {entry.encrypted && (
                              <span className="inline-flex items-center gap-0.5 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-[#73420a]">
                                <Lock className="h-2.5 w-2.5" /> ENCRYPTED
                              </span>
                            )}
                            {!entry.flags?.traversal_path && !entry.flags?.absolute_path && !entry.encrypted && (
                              <span className="text-[10px] text-[#7c5a99]">none</span>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {fe.engine === 'qpdf' && fe.result && (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
              <div className="well-recessed rounded-xl p-3">
                <div className="text-[#7c5a99]">PDF Version</div>
                <div className="mt-1 font-mono text-sm font-semibold text-[#a82673]">{String(fe.result.pdf_version || '—')}</div>
              </div>
              <div className="well-recessed rounded-xl p-3">
                <div className="text-[#7c5a99]">Pages</div>
                <div className="mt-1 font-mono text-sm font-semibold text-[#2b113d]">{String(fe.result.page_count ?? '—')}</div>
              </div>
              <div className="well-recessed rounded-xl p-3">
                <div className="text-[#7c5a99]">Encrypted</div>
                <div className="mt-1 font-mono text-sm font-semibold text-[#2b113d]">{String(fe.result.encrypted ?? false)}</div>
              </div>
              <div className="well-recessed rounded-xl p-3">
                <div className="text-[#7c5a99]">Linearized</div>
                <div className="mt-1 font-mono text-sm font-semibold text-[#2b113d]">{String(fe.result.linearized ?? false)}</div>
              </div>
            </div>
          )}

          {fe.engine === 'mediainfo' && fe.result && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="well-recessed rounded-xl p-3">
                  <div className="text-[#7c5a99]">Container</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-[#a82673]">
                    {String((fe.result.general as Record<string, unknown>)?.format || '—')}
                  </div>
                </div>
                <div className="well-recessed rounded-xl p-3">
                  <div className="text-[#7c5a99]">Duration</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-[#2b113d]">
                    {String((fe.result.general as Record<string, unknown>)?.duration_ms ?? '—')} ms
                  </div>
                </div>
                <div className="well-recessed rounded-xl p-3">
                  <div className="text-[#7c5a99]">Audio Streams</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-[#2b113d]">
                    {String((fe.result.stream_counts as Record<string, unknown>)?.audio ?? 0)}
                  </div>
                </div>
                <div className="well-recessed rounded-xl p-3">
                  <div className="text-[#7c5a99]">Video Streams</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-[#2b113d]">
                    {String((fe.result.stream_counts as Record<string, unknown>)?.video ?? 0)}
                  </div>
                </div>
              </div>
              {Array.isArray(fe.result.audio_streams) && fe.result.audio_streams.length > 0 && (
                <div className="well-recessed rounded-xl p-3 font-mono text-[11px] text-[#52326b]">
                  {fe.result.audio_streams.map((s: Record<string, unknown>, i: number) => (
                    <div key={i}>
                      Stream #{i + 1}: {String(s.format)} · {String(s.channels)} ch · {String(s.sampling_rate)} Hz
                      {s.bit_depth ? ` · ${String(s.bit_depth)}-bit` : ''}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {fe.notes?.length > 0 && <p className="text-[11px] text-[#6c4b87]">{fe.notes.join(' ')}</p>}
        </div>
      )}

      {/* Metadata */}
      <div className="glass-panel rounded-2xl p-4.5 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#6c4b87]">
            <Tag className="h-4 w-4 text-[#b83280]" />
            Extracted Metadata
          </div>
          <span className="rounded-md border border-[#7c5699]/80 bg-[#f4e4fc]/80 px-2 py-0.5 font-mono text-[11px] text-[#a82673]">
            provider: {file.metadata?.provider || 'none'}
          </span>
        </div>

        {metadataEntries.length > 0 ? (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {metadataEntries.map(([k, v]) => (
              <div key={k} className="well-recessed rounded-xl px-3 py-2.5">
                <div className="font-mono text-[10px] text-[#7c5a99]">{k}</div>
                <div className="mt-0.5 break-all font-mono text-xs text-[#2f1542]">{String(v)}</div>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-xs text-[#7c5a99]">No structured metadata tags present for this file.</div>
        )}
        {file.metadata?.notes?.length > 0 && (
          <p className="text-[11px] text-[#6c4b87]">{file.metadata.notes.join(' ')}</p>
        )}
      </div>
    </div>
  );
}
