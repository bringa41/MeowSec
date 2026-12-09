import React, { useState } from 'react';
import { formatBytes, formatHex } from '../api/client';
import type { EntropyReport } from '../types/meowsec';

export function EntropyChart({ report }: { report: EntropyReport }) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [hoveredBin, setHoveredBin] = useState<number | null>(null);
  const blocks = report.blocks || [];
  const histogram = report.summary?.histogram || [];

  const width = 760;
  const height = 230;
  const padL = 44;
  const padR = 18;
  const padT = 18;
  const padB = 30;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const points = blocks.map((b, i) => {
    const x = padL + (blocks.length <= 1 ? innerW / 2 : (i / (blocks.length - 1)) * innerW);
    const y = padT + innerH - (Math.min(8, Math.max(0, b.entropy)) / 8) * innerH;
    return { x, y, block: b, idx: i };
  });

  const linePath = points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
  const areaPath =
    points.length > 0
      ? `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${(padT + innerH).toFixed(1)} L ${points[0].x.toFixed(1)} ${(padT + innerH).toFixed(1)} Z`
      : '';

  const maxHist = Math.max(1, ...histogram.map((h) => h.count));
  const hovered = hoveredIdx !== null ? points[hoveredIdx] : null;
  const activeBin = hoveredBin !== null ? histogram[hoveredBin] : null;

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
      {/* Block Profile */}
      <div className="glass-panel rounded-2xl p-5 xl:col-span-2">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="font-display text-sm font-semibold text-[#2b113d]">Block Shannon Entropy Profile</h4>
            <p className="text-xs text-[#6c4b87]">
              Bits per byte (0.0 – 8.0) across {blocks.length} reported block{blocks.length === 1 ? '' : 's'} ·{' '}
              {formatBytes(report.options.block_size)} / block
            </p>
          </div>
          {hovered ? (
            <div className="rounded-lg border border-pink-400/40 bg-[#ffe0f1] px-3 py-1 font-mono text-xs text-[#962266] shadow-[0_0_15px_-5px_rgba(244,114,182,0.6)]">
              Offset {formatHex(hovered.block.offset, 6)} · {hovered.block.entropy.toFixed(4)} bits/B
            </div>
          ) : (
            <div className="font-mono text-[11px] text-[#6d37b8]/50">Hover blocks to inspect byte offset</div>
          )}
        </div>

        <div className="retro-crt w-full overflow-x-auto rounded-xl p-2">
          <svg viewBox={`0 0 ${width} ${height}`} className="h-56 w-full min-w-[460px]">
            <defs>
              <linearGradient id="entropyFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#f472b6" stopOpacity="0.42" />
                <stop offset="65%" stopColor="#c084fc" stopOpacity="0.15" />
                <stop offset="100%" stopColor="#a855f7" stopOpacity="0.0" />
              </linearGradient>
              <linearGradient id="entropyStroke" x1="0" y1="0" x2="1" y2="0">
                <stop offset="0%" stopColor="#f9a8d4" />
                <stop offset="50%" stopColor="#f472b6" />
                <stop offset="100%" stopColor="#c084fc" />
              </linearGradient>
              <filter id="lineGlow" x="-10%" y="-20%" width="120%" height="140%">
                <feGaussianBlur stdDeviation="2.5" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {[0, 2, 4, 6, 8].map((val) => {
              const y = padT + innerH - (val / 8) * innerH;
              return (
                <g key={val}>
                  <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="rgba(148,163,184,0.12)" strokeDasharray="3 4" />
                  <text x={padL - 8} y={y + 4} textAnchor="end" fill="#64748b" fontSize="10" fontFamily="monospace">
                    {val}.0
                  </text>
                </g>
              );
            })}

            {(() => {
              const y75 = padT + innerH - (7.5 / 8) * innerH;
              return (
                <g>
                  <line x1={padL} y1={y75} x2={width - padR} y2={y75} stroke="rgba(251,146,60,0.5)" strokeDasharray="5 4" />
                  <text x={width - padR - 4} y={y75 - 5} textAnchor="end" fill="#fb923c" fontSize="9.5" fontFamily="monospace">
                    7.5 high-randomness threshold
                  </text>
                </g>
              );
            })()}

            {areaPath && <path d={areaPath} fill="url(#entropyFill)" />}
            {linePath && (
              <path
                d={linePath}
                fill="none"
                stroke="url(#entropyStroke)"
                strokeWidth="2.4"
                strokeLinejoin="round"
                filter="url(#lineGlow)"
              />
            )}

            {hovered && (
              <line
                x1={hovered.x}
                y1={padT}
                x2={hovered.x}
                y2={padT + innerH}
                stroke="rgba(249,168,212,0.55)"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
            )}

            {points.map((p) => (
              <g key={p.idx}>
                {(points.length <= 64 || hoveredIdx === p.idx) && (
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={hoveredIdx === p.idx ? 5.5 : 3.2}
                    fill={p.block.entropy >= 7.5 ? '#fb7185' : '#f9a8d4'}
                    stroke="#0b0814"
                    strokeWidth="1.8"
                  />
                )}
                <rect
                  x={p.x - Math.max(8, innerW / Math.max(1, points.length) / 2)}
                  y={padT}
                  width={Math.max(16, innerW / Math.max(1, points.length))}
                  height={innerH}
                  fill="transparent"
                  onMouseEnter={() => setHoveredIdx(p.idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                />
              </g>
            ))}

            <text x={padL} y={height - 6} fill="#64748b" fontSize="10" fontFamily="monospace">
              0x000000
            </text>
            <text x={width - padR} y={height - 6} textAnchor="end" fill="#64748b" fontSize="10" fontFamily="monospace">
              {formatHex(report.target.size_bytes, 6)} ({formatBytes(report.target.size_bytes)})
            </text>
          </svg>
        </div>
      </div>

      {/* Histogram */}
      <div className="glass-panel flex flex-col justify-between rounded-2xl p-5">
        <div>
          <h4 className="font-display text-sm font-semibold text-[#2b113d]">Entropy Distribution</h4>
          <p className="mb-3 text-xs text-[#6c4b87]">
            32 bins (0.25-bit steps) across {report.summary.total_blocks} block{report.summary.total_blocks === 1 ? '' : 's'}
          </p>
        </div>

        <div className="retro-crt flex h-48 items-end gap-[2px] rounded-xl px-2.5 pt-4 pb-2">
          {histogram.map((bin, idx) => {
            const pct = (bin.count / maxHist) * 100;
            const high = bin.lower_bound >= 7.0;
            const isActive = hoveredBin === idx;
            return (
              <div
                key={idx}
                onMouseEnter={() => setHoveredBin(idx)}
                onMouseLeave={() => setHoveredBin(null)}
                className="flex h-full flex-1 flex-col justify-end"
              >
                <div
                  style={{ height: `${bin.count > 0 ? Math.max(7, pct) : 0}%` }}
                  className={`w-full rounded-t-sm transition-all duration-150 ${
                    high
                      ? isActive
                        ? 'bg-rose-300 shadow-[0_0_10px_rgba(251,113,133,0.7)]'
                        : 'bg-gradient-to-t from-rose-500/80 to-pink-300/90'
                      : isActive
                      ? 'bg-pink-200 shadow-[0_0_10px_rgba(244,114,182,0.7)]'
                      : 'bg-gradient-to-t from-purple-500/75 to-pink-300/90'
                  }`}
                />
              </div>
            );
          })}
        </div>

        <div className="mt-2 flex items-center justify-between font-mono text-[10px] text-[#7c5a99]">
          {activeBin ? (
            <span className="text-cyan-300">
              [{activeBin.lower_bound.toFixed(2)}–{activeBin.upper_bound.toFixed(2)}]: {activeBin.count} block(s)
            </span>
          ) : (
            <>
              <span>0.0</span>
              <span>2.0</span>
              <span>4.0</span>
              <span>6.0</span>
              <span>8.0</span>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
