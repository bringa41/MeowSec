import React, { useState } from 'react';
import { Check, Copy, AlertTriangle, ShieldAlert, ShieldCheck, Info, CircleDot } from 'lucide-react';
import type { Severity, Verdict } from '../types/meowsec';

export function MeowSecLogo({ className = 'w-10 h-10' }: { className?: string }) {
  return (
    <svg viewBox="0 0 48 48" fill="none" className={className} aria-hidden="true">
      {/* Cute retro pixel-style rounded frame with hard shadow */}
      <rect x="6" y="7" width="38" height="38" rx="8" fill="#4e2d66" />
      <rect x="4" y="5" width="38" height="38" rx="8" fill="#ffe6f4" stroke="#4e2d66" strokeWidth="2.4" />
      {/* Kitty ears */}
      <path d="M12 20L14 11L20 16H26L32 11L34 20Z" fill="#ffb3d9" stroke="#4e2d66" strokeWidth="2.2" strokeLinejoin="round" />
      {/* Inner pink ears */}
      <path d="M14.8 18L15.6 14L18.5 16.5Z" fill="#ff7eb8" />
      <path d="M31.2 18L30.4 14L27.5 16.5Z" fill="#ff7eb8" />
      {/* Cute kitty head */}
      <rect x="11" y="17" width="24" height="19" rx="9" fill="#ffffff" stroke="#4e2d66" strokeWidth="2.2" />
      {/* Sparkling cute eyes */}
      <circle cx="18.2" cy="25.2" r="2.5" fill="#3a1c52" />
      <circle cx="17.4" cy="24.3" r="0.9" fill="#ffffff" />
      <circle cx="27.8" cy="25.2" r="2.5" fill="#3a1c52" />
      <circle cx="27.0" cy="24.3" r="0.9" fill="#ffffff" />
      {/* Rosy blush cheeks */}
      <ellipse cx="14.3" cy="28.3" rx="2.3" ry="1.3" fill="#ff9cc8" />
      <ellipse cx="31.7" cy="28.3" rx="2.3" ry="1.3" fill="#ff9cc8" />
      {/* Cute 'w' kitty mouth & tiny pink nose */}
      <polygon points="22,27.2 24,27.2 23,28.5" fill="#ff7eb8" />
      <path d="M20.2 29.5Q21.6 31.2 23 29.5Q24.4 31.2 25.8 29.5" stroke="#4e2d66" strokeWidth="1.6" strokeLinecap="round" fill="none" />
      {/* Little sparkle star */}
      <path d="M36.5 9L37.4 11.4L39.8 12.3L37.4 13.2L36.5 15.6L35.6 13.2L33.2 12.3L35.6 11.4Z" fill="#c084fc" />
    </svg>
  );
}

export function RetroWindowBar({
  title,
  tag,
  accent = 'pink',
}: {
  title: string;
  tag?: string;
  accent?: 'pink' | 'lavender' | 'mint';
}) {
  const accentCls =
    accent === 'mint'
      ? 'retro-bar-mint'
      : accent === 'lavender'
      ? 'retro-bar-lavender'
      : 'retro-bar-pink';

  return (
    <div className={`retro-bar ${accentCls} flex items-center justify-between gap-2 border-b-2 border-[#4e2d66] px-3.5 py-1.5 shadow-[inset_0_2px_0_rgba(255,255,255,0.55)]`}>
      <div className="flex min-w-0 items-center gap-2">
        <span className="retro-bar-title font-pixel text-[10px]">✿</span>
        <span className="retro-bar-title font-pixel truncate text-[11px] font-bold">{title}</span>
        {tag && (
          <span className="retro-bar-tag hidden rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold sm:inline">
            {tag}
          </span>
        )}
      </div>
      <div className="flex shrink-0 items-center gap-1" aria-hidden="true">
        <span className="retro-win-btn">_</span>
        <span className="retro-win-btn">□</span>
        <span className="retro-win-btn">×</span>
      </div>
    </div>
  );
}

export function VerdictBadge({ verdict }: { verdict: Verdict | string }) {
  const styles: Record<string, { cls: string; label: string; Icon: React.ElementType }> = {
    'highly-suspicious': {
      cls: 'bg-[#ffd4e2] text-[#7a1638] border-[#9e224b]',
      label: 'Highly Suspicious',
      Icon: ShieldAlert,
    },
    suspicious: {
      cls: 'bg-[#ffebc4] text-[#73420a] border-[#9c6117]',
      label: 'Suspicious Indicators',
      Icon: AlertTriangle,
    },
    'not-suspicious': {
      cls: 'bg-[#efe2fa] text-[#4a2b66] border-[#7f5a9e]',
      label: 'No Indicators Found',
      Icon: CircleDot,
    },
    none: {
      cls: 'bg-[#f4ecf7] text-[#6a4e80] border-[#9f82b5]',
      label: 'None',
      Icon: Info,
    },
  };
  const cfg = styles[verdict] || styles.none;
  const Icon = cfg.Icon;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border-[1.5px] px-2.5 py-0.5 text-[11px] font-bold shadow-[1px_1px_0_rgba(78,45,102,0.22)] ${cfg.cls}`}>
      <Icon className="h-3 w-3 shrink-0" />
      {cfg.label}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const map: Record<string, string> = {
    critical: 'bg-[#ffc2d6] text-[#781233] border-[#9c1d46]',
    high: 'bg-[#ffd8bf] text-[#7d360d] border-[#a84d19]',
    medium: 'bg-[#ffefc2] text-[#704b0a] border-[#996b17]',
    low: 'bg-[#dfd6ff] text-[#3d2375] border-[#6646a8]',
    info: 'bg-[#efe3f7] text-[#4f2e69] border-[#825ca1]',
  };
  return (
    <span className={`inline-flex items-center rounded border-[1.5px] px-2 py-0.5 font-pixel text-[9px] font-bold uppercase ${map[severity] || map.info}`}>
      {severity}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  const map: Record<string, string> = {
    ok: 'bg-[#d0f7e5] text-[#14573a] border-[#27855c]',
    verified: 'bg-[#c5f5df] text-[#114f34] border-[#227a54]',
    valid: 'bg-[#d0f7e5] text-[#14573a] border-[#27855c]',
    passed: 'bg-[#d0f7e5] text-[#14573a] border-[#27855c]',
    exported: 'bg-[#d0f7e5] text-[#14573a] border-[#27855c]',
    partial: 'bg-[#ffedc2] text-[#6e4609] border-[#9e6816]',
    incomplete: 'bg-[#ffedc2] text-[#6e4609] border-[#9e6816]',
    'already-exists': 'bg-[#ffedc2] text-[#6e4609] border-[#9e6816]',
    warning: 'bg-[#ffedc2] text-[#6e4609] border-[#9e6816]',
    unsupported: 'bg-[#ede2f5] text-[#55366e] border-[#8462a1]',
    empty: 'bg-[#ede2f5] text-[#55366e] border-[#8462a1]',
    'tool-unavailable': 'bg-[#ede2f5] text-[#55366e] border-[#8462a1]',
    malformed: 'bg-[#ffd9c2] text-[#7a340b] border-[#a84e1b]',
    'size-limit-exceeded': 'bg-[#ffd9c2] text-[#7a340b] border-[#a84e1b]',
    timeout: 'bg-[#ffd9c2] text-[#7a340b] border-[#a84e1b]',
    failed: 'bg-[#ffc7da] text-[#781434] border-[#a1224b]',
    changed: 'bg-[#ffc7da] text-[#781434] border-[#a1224b]',
    missing: 'bg-[#ffc7da] text-[#781434] border-[#a1224b]',
    'invalid-manifest': 'bg-[#ffc7da] text-[#781434] border-[#a1224b]',
    'invalid-custody-chain': 'bg-[#ffc7da] text-[#781434] border-[#a1224b]',
    'hash-mismatch': 'bg-[#ffc7da] text-[#781434] border-[#a1224b]',
    'broken-link': 'bg-[#ffc7da] text-[#781434] border-[#a1224b]',
  };
  return (
    <span className={`inline-flex items-center gap-1 rounded border-[1.5px] px-2 py-0.5 font-mono text-[11px] font-semibold ${map[status] || 'bg-[#ede2f5] text-[#4e2d66] border-[#7c5699]'}`}>
      {status === 'verified' && <ShieldCheck className="h-3 w-3" />}
      {status}
    </span>
  );
}

export function CopyableCode({ value, truncate = false, label }: { value: string; truncate?: boolean; label?: string }) {
  const [copied, setCopied] = useState(false);
  if (!value) return <span className="text-xs text-[#7d5e94]">—</span>;

  const copy = () => {
    navigator.clipboard?.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  return (
    <div className="well-recessed inline-flex max-w-full items-center gap-1.5 rounded-md px-2.5 py-1 font-mono text-xs text-[#34184a]">
      {label && <span className="font-pixel text-[9px] font-bold uppercase text-[#9d3878]">{label}</span>}
      <span className={truncate ? 'max-w-[180px] truncate sm:max-w-[260px]' : 'break-all'} title={value}>
        {value}
      </span>
      <button
        type="button"
        onClick={copy}
        className="shrink-0 rounded p-0.5 text-[#6f488c] transition hover:bg-[#f6d5ec] hover:text-[#34184a]"
        title="Copy to clipboard"
      >
        {copied ? <Check className="h-3.5 w-3.5 text-[#1f7a53]" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
    </div>
  );
}

export function HexSignatureStrip({ hex }: { hex: string }) {
  const [copied, setCopied] = useState(false);
  if (!hex) {
    return <span className="font-mono text-xs text-[#7d5e94]">(empty file — 0 leading bytes)</span>;
  }
  const clean = hex.replace(/\s+/g, '').toUpperCase();
  const pairs: string[] = [];
  let ascii = '';
  for (let i = 0; i < clean.length; i += 2) {
    const pair = clean.slice(i, i + 2);
    if (pair.length === 2) {
      pairs.push(pair);
      const code = parseInt(pair, 16);
      ascii += code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : '.';
    }
  }

  return (
    <div className="retro-crt flex flex-wrap items-center justify-between gap-2 rounded-lg px-3 py-2">
      <div className="flex flex-wrap items-center gap-1 font-mono text-[11px]">
        {pairs.map((b, idx) => (
          <span
            key={idx}
            className={`rounded px-1 py-0.5 ${
              idx < 4
                ? 'bg-[#f472b6]/30 text-[#ffd1ea] font-bold'
                : 'bg-white/10 text-[#e9d5ff]'
            }`}
          >
            {b}
          </span>
        ))}
        <span className="ml-2 border-l border-pink-300/30 pl-2.5 text-[#f9a8d4]">{ascii}</span>
      </div>
      <button
        type="button"
        onClick={() => {
          navigator.clipboard?.writeText(clean);
          setCopied(true);
          setTimeout(() => setCopied(false), 1400);
        }}
        className="shrink-0 rounded p-1 text-pink-200 transition hover:bg-white/15"
        title="Copy hex signature"
      >
        {copied ? <Check className="h-3.5 w-3.5 text-emerald-300" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
    </div>
  );
}

export function ForensicDisclaimerBanner({ text }: { text?: string }) {
  return (
    <div className="flex items-center gap-3 rounded-xl border-2 border-[#4e2d66] bg-[#fff0fa] px-4 py-2.5 text-xs text-[#432359] shadow-[3px_3px_0_rgba(78,45,102,0.22)]">
      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border-[1.5px] border-[#4e2d66] bg-[#ffb8de] font-pixel text-[10px] text-[#3a1652]">
        !
      </span>
      <p className="font-medium leading-relaxed">
        <span className="font-pixel text-[10px] font-bold text-[#8c2769]">FORENSIC NOTE: </span>
        {text ||
          'Findings are indicators that require human verification. A finding never proves a file is malicious, and the absence of findings never proves a file is safe.'}
      </p>
    </div>
  );
}
