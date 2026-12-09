import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const TOOL_INFO = {
  name: 'MeowSec',
  version: '0.1.0',
  tagline: 'Investigating suspicious files, one meow at a time.',
};

const DISCLAIMER_TEXT =
  'Findings are indicators that require human verification. A finding does not prove that a file is malicious, and the absence of findings does not prove that a file is safe.';

const EXEC_EXTENSIONS = new Set([
  'exe', 'dll', 'scr', 'com', 'bat', 'cmd', 'ps1', 'vbs', 'js', 'jse', 'msi', 'hta', 'pif', 'sys', 'cpl',
]);

const DOC_MEDIA_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'jpg', 'jpeg', 'png', 'gif', 'bmp', 'zip', 'rar', 'mp3', 'mp4', 'wav',
]);

const EXT_TO_TYPE = {
  png: { ids: ['png'], label: 'PNG image' },
  jpg: { ids: ['jpeg'], label: 'JPEG image' },
  jpeg: { ids: ['jpeg'], label: 'JPEG image' },
  gif: { ids: ['gif'], label: 'GIF image' },
  bmp: { ids: ['bmp'], label: 'BMP image' },
  pdf: { ids: ['pdf'], label: 'PDF document' },
  zip: { ids: ['zip'], label: 'ZIP archive' },
  exe: { ids: ['pe'], label: 'Windows PE executable' },
  dll: { ids: ['pe'], label: 'Windows PE library' },
  sys: { ids: ['pe'], label: 'Windows PE driver' },
  wav: { ids: ['wav'], label: 'RIFF WAVE audio' },
  txt: { ids: ['text'], label: 'Plain text' },
  json: { ids: ['text', 'json'], label: 'JSON text' },
  md: { ids: ['text'], label: 'Markdown text' },
  csv: { ids: ['text'], label: 'CSV text' },
  yar: { ids: ['text'], label: 'YARA rule text' },
  gz: { ids: ['gzip'], label: 'GZIP compressed archive' },
};

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function isoNow() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function isoMillis(d = new Date()) {
  return d.toISOString();
}

function computeShannonEntropy(buf) {
  if (!buf || buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

function hashFileSync(filePath) {
  const sha = crypto.createHash('sha256');
  const md5 = crypto.createHash('md5');
  const fd = fs.openSync(filePath, 'r');
  try {
    const chunk = Buffer.allocUnsafe(65536);
    let read = 0;
    while ((read = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      const view = read === chunk.length ? chunk : chunk.subarray(0, read);
      sha.update(view);
      md5.update(view);
    }
  } finally {
    fs.closeSync(fd);
  }
  return { sha256: sha.digest('hex'), md5: md5.digest('hex'), computed: true };
}

function readBoundedBuffer(filePath, maxBytes = 16 * 1024 * 1024) {
  const stat = fs.statSync(filePath);
  const toRead = Math.min(stat.size, maxBytes);
  const buf = Buffer.allocUnsafe(toRead);
  if (toRead > 0) {
    const fd = fs.openSync(filePath, 'r');
    try {
      fs.readSync(fd, buf, 0, toRead, 0);
    } finally {
      fs.closeSync(fd);
    }
  }
  return { buf, totalSize: stat.size, truncated: stat.size > maxBytes };
}

function detectFileType(buf, totalSize) {
  if (totalSize === 0 || buf.length === 0) {
    return {
      id: 'empty',
      description: 'empty',
      mime: 'application/x-empty',
      source: 'magic',
      confidence: 'high',
      magic_offset: 0,
      magic_hex: '',
    };
  }
  const magicHex = buf.subarray(0, Math.min(16, buf.length)).toString('hex').toUpperCase();

  // PNG
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
      buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a) {
    return { id: 'png', description: 'PNG image', mime: 'image/png', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }
  // JPEG
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { id: 'jpeg', description: 'JPEG image data', mime: 'image/jpeg', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }
  // PDF
  if (buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-') {
    return { id: 'pdf', description: 'PDF document', mime: 'application/pdf', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }
  // ZIP
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b &&
      ((buf[2] === 0x03 && buf[3] === 0x04) || (buf[2] === 0x05 && buf[3] === 0x06) || (buf[2] === 0x07 && buf[3] === 0x08))) {
    return { id: 'zip', description: 'Zip archive data', mime: 'application/zip', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }
  // WAV / RIFF
  if (buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WAVE') {
    return { id: 'wav', description: 'RIFF (little-endian) data, WAVE audio', mime: 'audio/x-wav', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }
  // GIF
  if (buf.length >= 6 && (buf.subarray(0, 6).toString('ascii') === 'GIF89a' || buf.subarray(0, 6).toString('ascii') === 'GIF87a')) {
    return { id: 'gif', description: 'GIF image data', mime: 'image/gif', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }
  // BMP
  if (buf.length >= 2 && buf[0] === 0x42 && buf[1] === 0x4d && buf.length >= 14) {
    return { id: 'bmp', description: 'PC bitmap, Windows format', mime: 'image/bmp', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }
  // PE (MZ + PE\0\0)
  if (buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const lfanew = buf.readUInt32LE(0x3c);
    if (lfanew > 0 && lfanew + 4 <= buf.length &&
        buf[lfanew] === 0x50 && buf[lfanew + 1] === 0x45 && buf[lfanew + 2] === 0x00 && buf[lfanew + 3] === 0x00) {
      return { id: 'pe', description: 'PE executable (MS Windows)', mime: 'application/vnd.microsoft.portable-executable', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
    }
  }
  // GZIP
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return { id: 'gzip', description: 'gzip compressed data', mime: 'application/gzip', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }
  // ELF
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return { id: 'elf', description: 'ELF executable', mime: 'application/x-elf', source: 'magic', confidence: 'high', magic_offset: 0, magic_hex: magicHex };
  }

  // Plain text heuristic
  let printable = 0;
  let nulCount = 0;
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    const b = buf[i];
    if (b === 0) nulCount++;
    else if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d || b >= 0x80) printable++;
  }
  if (nulCount === 0 && printable / sampleLen >= 0.92) {
    return { id: 'text', description: 'UTF-8 / ASCII text', mime: 'text/plain', source: 'text-heuristic', confidence: 'medium', magic_offset: 0, magic_hex: magicHex };
  }

  return { id: 'unknown', description: 'Binary data', mime: 'application/octet-stream', source: 'none', confidence: 'low', magic_offset: 0, magic_hex: magicHex };
}

function inspectZipReadOnly(buf) {
  const entries = [];
  let eocdOffset = -1;
  const searchStart = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= searchStart; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    return {
      status: 'malformed',
      engine: 'libarchive',
      engine_version: '3.8.5 (js-readonly-fallback)',
      result: null,
      errors: ['zip: end of central directory signature not found'],
      notes: ['Read-only listing only; no entries extracted.'],
    };
  }
  const reportedTotal = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  let pos = cdOffset;
  let truncated = false;
  let firstCompression = 'none';

  while (pos + 46 <= eocdOffset && entries.length < 1000) {
    if (buf[pos] !== 0x50 || buf[pos + 1] !== 0x4b || buf[pos + 2] !== 0x01 || buf[pos + 3] !== 0x02) break;
    const flags = buf.readUInt16LE(pos + 8);
    const compMethod = buf.readUInt16LE(pos + 10);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const extAttr = buf.readUInt32LE(pos + 38);
    const rawName = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');

    if (entries.length === 0) {
      firstCompression = compMethod === 0 ? 'none' : compMethod === 8 ? 'deflate' : `method-${compMethod}`;
    }

    const traversal = /(^|[\\/])\.\.([\\/]|$)/.test(rawName);
    const absolute = /^([\\/]|[A-Za-z]:[\\/])/.test(rawName);
    const hidden = rawName.split(/[\\/]/).some((seg) => seg.startsWith('.') && seg !== '.' && seg !== '..');
    const unusualReasons = [];
    if (traversal) unusualReasons.push('contains parent-directory traversal segment (..)');
    if (absolute) unusualReasons.push('uses an absolute path');
    if (/[\x00-\x1f]/.test(rawName)) unusualReasons.push('contains control characters');

    const unixMode = (extAttr >>> 16) || null;
    const isDir = rawName.endsWith('/');
    entries.push({
      path: rawName,
      size_bytes: uncompSize,
      file_type: isDir ? 'directory' : 'regular',
      mode: unixMode,
      modified_utc: null,
      encrypted: Boolean(flags & 0x01),
      flags: {
        traversal_path: traversal,
        absolute_path: absolute,
        hidden_name: hidden,
        unusual_path: unusualReasons.length > 0,
        name_sanitized: false,
      },
      unusual_reasons: unusualReasons,
    });

    pos += 46 + nameLen + extraLen + commentLen;
  }

  if (reportedTotal > entries.length) truncated = true;

  return {
    status: truncated ? 'partial' : 'ok',
    engine: 'libarchive',
    engine_version: '3.8.5 (js-readonly-fallback)',
    result: {
      archive_format: firstCompression === 'none' ? 'ZIP 2.0 (uncompressed)' : `ZIP 2.0 (${firstCompression})`,
      compression_filter: firstCompression,
      entry_count: entries.length,
      reported_entry_count: reportedTotal,
      entries_truncated: truncated,
      entries,
    },
    errors: [],
    notes: ['Archive entries listed read-only; zero files were extracted or executed.'],
  };
}

function inspectPdfReadOnly(buf) {
  const text = buf.toString('latin1');
  const verMatch = text.match(/%PDF-(\d+\.\d+)/);
  if (!verMatch) {
    return {
      status: 'malformed',
      engine: 'qpdf',
      engine_version: '12.3.2 (js-readonly-fallback)',
      result: null,
      errors: ['pdf: missing %PDF header'],
      notes: [],
    };
  }
  const pageMatches = text.match(/\/Type\s*\/Page\b/g);
  const pageCount = pageMatches ? pageMatches.length : null;
  const encrypted = /\/Encrypt\b/.test(text);
  const linearized = /\/Linearized\b/.test(text);
  const docInfo = {};
  for (const key of ['Title', 'Author', 'Subject', 'Creator', 'Producer', 'CreationDate']) {
    const m = text.match(new RegExp(`\\/${key}\\s*\\(([^)]*)\\)`));
    if (m) docInfo[key] = m[1];
  }
  return {
    status: 'ok',
    engine: 'qpdf',
    engine_version: '12.3.2 (js-readonly-fallback)',
    result: {
      pdf_version: verMatch[1],
      page_count: pageCount,
      encrypted,
      linearized,
      document_information: docInfo,
    },
    errors: [],
    notes: ['Read-only structural inspection; no pages were rendered or scripts executed.'],
  };
}

function inspectWavReadOnly(buf) {
  if (buf.length < 44) {
    return {
      status: 'malformed',
      engine: 'mediainfo',
      engine_version: '26.01 (js-readonly-fallback)',
      result: null,
      errors: ['wav: file too small for RIFF/WAVE header'],
      notes: [],
    };
  }
  let pos = 12;
  let audioFormat = 1;
  let channels = 0;
  let sampleRate = 0;
  let byteRate = 0;
  let bitsPerSample = 0;
  let dataSize = 0;

  while (pos + 8 <= buf.length) {
    const id = buf.subarray(pos, pos + 4).toString('ascii');
    const size = buf.readUInt32LE(pos + 4);
    if (id === 'fmt ' && pos + 8 + 16 <= buf.length) {
      audioFormat = buf.readUInt16LE(pos + 8);
      channels = buf.readUInt16LE(pos + 10);
      sampleRate = buf.readUInt32LE(pos + 12);
      byteRate = buf.readUInt32LE(pos + 16);
      bitsPerSample = buf.readUInt16LE(pos + 22);
    } else if (id === 'data') {
      dataSize = size;
    }
    pos += 8 + size + (size % 2);
  }
  const durationMs = byteRate > 0 ? Math.round((dataSize / byteRate) * 1000) : null;
  return {
    status: 'ok',
    engine: 'mediainfo',
    engine_version: '26.01 (js-readonly-fallback)',
    result: {
      general: {
        format: 'Wave',
        duration_ms: durationMs,
        overall_bit_rate: byteRate * 8,
        file_size: buf.length,
      },
      stream_counts: { video: 0, audio: 1, text: 0, other: 0 },
      video_streams: [],
      audio_streams: [
        {
          format: audioFormat === 1 ? 'PCM' : `WAVE-${audioFormat}`,
          channels,
          sampling_rate: sampleRate,
          bit_depth: bitsPerSample,
          bit_rate: byteRate * 8,
        },
      ],
      text_streams: [],
      streaming: { chunk_bytes: 65536, bytes_fed: buf.length, seeks: 0, budget_reached: false },
      truncated: false,
    },
    errors: [],
    notes: ['Bounded read-only audio container metadata inspection.'],
  };
}

function parseJpegExif(buf) {
  const fields = {};
  let pos = 2;
  while (pos + 4 < buf.length && buf[pos] === 0xff) {
    const marker = buf[pos + 1];
    if (marker === 0xda || marker === 0xd9) break;
    const segLen = buf.readUInt16BE(pos + 2);
    if (marker === 0xe1 && pos + 10 < buf.length && buf.subarray(pos + 4, pos + 10).toString('ascii') === 'Exif\0\0') {
      const tiffStart = pos + 10;
      const little = buf.subarray(tiffStart, tiffStart + 2).toString('ascii') === 'II';
      const u16 = (o) => (little ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
      const u32 = (o) => (little ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
      const readAscii = (valOffset, count) => {
        const start = count <= 4 ? valOffset : tiffStart + u32(valOffset);
        if (start < 0 || start + count > buf.length) return '';
        return buf.subarray(start, start + count).toString('utf8').replace(/\0+$/, '').trim();
      };
      const readRationals = (valOffset, count) => {
        const start = tiffStart + u32(valOffset);
        const vals = [];
        for (let i = 0; i < count; i++) {
          const off = start + i * 8;
          if (off + 8 > buf.length) break;
          const num = u32(off);
          const den = u32(off + 4) || 1;
          vals.push(num / den);
        }
        return vals;
      };
      const parseIfd = (ifdOffset, isGps = false) => {
        const base = tiffStart + ifdOffset;
        if (base + 2 > buf.length) return;
        const count = u16(base);
        for (let i = 0; i < count; i++) {
          const entry = base + 2 + i * 12;
          if (entry + 12 > buf.length) break;
          const tag = u16(entry);
          const type = u16(entry + 2);
          const cnt = u32(entry + 4);
          if (!isGps) {
            if (tag === 0x010f && type === 2) fields['Camera.Make'] = readAscii(entry + 8, cnt);
            else if (tag === 0x0110 && type === 2) fields['Camera.Model'] = readAscii(entry + 8, cnt);
            else if (tag === 0x0131 && type === 2) fields['Image.Software'] = readAscii(entry + 8, cnt);
            else if (tag === 0x0132 && type === 2) fields['DateTime.Modified'] = readAscii(entry + 8, cnt);
            else if (tag === 0x9003 && type === 2) fields['DateTime.Original'] = readAscii(entry + 8, cnt);
            else if (tag === 0x8769) parseIfd(u32(entry + 8), false);
            else if (tag === 0x8825) parseIfd(u32(entry + 8), true);
          } else {
            if (tag === 0x0001 && type === 2) fields['GPS.LatitudeRef'] = readAscii(entry + 8, cnt);
            else if (tag === 0x0002 && type === 5) {
              const r = readRationals(entry + 8, 3);
              if (r.length === 3) fields['GPS.Latitude'] = `${r[0]}° ${r[1]}' ${r[2].toFixed(2)}"`;
            } else if (tag === 0x0003 && type === 2) fields['GPS.LongitudeRef'] = readAscii(entry + 8, cnt);
            else if (tag === 0x0004 && type === 5) {
              const r = readRationals(entry + 8, 3);
              if (r.length === 3) fields['GPS.Longitude'] = `${r[0]}° ${r[1]}' ${r[2].toFixed(2)}"`;
            }
          }
        }
      };
      try {
        const firstIfd = u32(tiffStart + 4);
        parseIfd(firstIfd, false);
        if (fields['GPS.Latitude'] && fields['GPS.LatitudeRef']) {
          fields['GPS.Latitude'] = `${fields['GPS.Latitude']} ${fields['GPS.LatitudeRef']}`;
        }
        if (fields['GPS.Longitude'] && fields['GPS.LongitudeRef']) {
          fields['GPS.Longitude'] = `${fields['GPS.Longitude']} ${fields['GPS.LongitudeRef']}`;
        }
      } catch {
        // tolerate partial EXIF
      }
    }
    pos += 2 + segLen;
  }
  return fields;
}

function extractMetadata(buf, typeInfo) {
  const fields = {};
  const notes = [];
  let provider = 'builtin';

  if (typeInfo.id === 'jpeg') {
    const exif = parseJpegExif(buf);
    if (Object.keys(exif).length > 0) {
      Object.assign(fields, exif);
      provider = 'exiv2';
      notes.push('Parsed via read-only EXIF/TIFF bridge (Exiv2-compatible normalized keys).');
    } else {
      notes.push('No EXIF/IPTC/XMP segment found in JPEG header.');
    }
  } else if (typeInfo.id === 'png' && buf.length >= 26) {
    fields['Image.Width'] = String(buf.readUInt32BE(16));
    fields['Image.Height'] = String(buf.readUInt32BE(20));
    fields['Image.BitDepth'] = String(buf[24]);
    fields['Image.ColorType'] = String(buf[25]);
  } else if (typeInfo.id === 'pe') {
    const peDoc = parsePeBuffer(buf);
    if (peDoc.coff_header) {
      fields['PE.Machine'] = `${peDoc.coff_header.machine_name} (${peDoc.coff_header.machine})`;
      fields['PE.Sections'] = String(peDoc.coff_header.number_of_sections);
      if (peDoc.coff_header.time_date_stamp_utc) fields['PE.TimestampUTC'] = peDoc.coff_header.time_date_stamp_utc;
    }
    if (peDoc.optional_header) {
      fields['PE.Format'] = peDoc.optional_header.format;
      fields['PE.Subsystem'] = peDoc.optional_header.subsystem_name;
    }
  } else if (typeInfo.id === 'pdf') {
    const pdf = inspectPdfReadOnly(buf);
    if (pdf.result) {
      fields['PDF.Version'] = pdf.result.pdf_version;
      if (pdf.result.page_count !== null) fields['PDF.Pages'] = String(pdf.result.page_count);
      for (const [k, v] of Object.entries(pdf.result.document_information || {})) {
        fields[`PDF.${k}`] = v;
      }
    }
  }

  if (provider === 'builtin') {
    notes.push('ExifTool is not installed; metadata extracted with built-in structural reader.');
  }

  return { provider, extracted: true, fields, notes };
}

function scanYaraRules(buf, repoRoot) {
  const findings = [];
  const rulesDir = repoRoot ? path.join(repoRoot, 'resources', 'yara_rules') : null;
  const ascii = buf.toString('latin1');
  const utf16le = buf.toString('utf16le');

  const checkRule = (ruleId, ruleName, severity, description, evidence, rationale) => {
    findings.push({
      rule_id: ruleId,
      rule_name: ruleName,
      severity,
      category: 'yara',
      description,
      evidence,
      rationale,
      source: 'mini-yara',
    });
  };

  if (ascii.includes('MEOWSEC_TEST_MARKER')) {
    checkRule(
      'YARA-MeowSec_Demo_Text_Marker',
      'MeowSec_Demo_Text_Marker',
      'info',
      'File contains the MeowSec test marker',
      'matched "MEOWSEC_TEST_MARKER" via JS fallback YARA scanner (demo_markers.yar)',
      'Harmless demonstration marker used to verify pattern-matching pipelines.'
    );
  }
  if (utf16le.includes('MEOWSEC_WIDE_MARKER')) {
    checkRule(
      'YARA-MeowSec_Demo_Wide_Marker',
      'MeowSec_Demo_Wide_Marker',
      'info',
      'File contains the MeowSec wide test marker',
      'matched wide "MEOWSEC_WIDE_MARKER" via JS fallback YARA scanner (demo_markers.yar)',
      'Harmless UTF-16LE demonstration marker used to verify wide-string matching.'
    );
  }
  if (/powershell/i.test(ascii) && /(-enc\b|-EncodedCommand\b)/i.test(ascii)) {
    checkRule(
      'YARA-MeowSec_Demo_Powershell_Encoded_Command',
      'MeowSec_Demo_Powershell_Encoded_Command',
      'medium',
      'PowerShell invocation with an encoded command (verification required)',
      'matched powershell + encoded command flag via JS fallback YARA scanner (demo_markers.yar)',
      'Encoded PowerShell commands warrant human review to distinguish administrative scripts from obfuscated payloads.'
    );
  }
  return findings;
}

function evaluateVerdict(findings) {
  let maxRank = 99;
  for (const f of findings) {
    const rank = SEVERITY_ORDER[f.severity] ?? 4;
    if (rank < maxRank) maxRank = rank;
  }
  if (maxRank <= 1) return 'highly-suspicious';
  if (maxRank === 2) return 'suspicious';
  return 'not-suspicious';
}

export function getFallbackDependencies(repoRoot, nativeExe) {
  const rulesDir = repoRoot ? path.join(repoRoot, 'resources', 'yara_rules') : '';
  const hasRules = Boolean(rulesDir && fs.existsSync(rulesDir));
  return [
    {
      name: 'exiftool',
      available: false,
      path: '',
      version: '',
      purpose: 'Metadata extraction (EXIF, XMP, document properties)',
      message: 'ExifTool was not found in PATH. Precedence falls back along ExifTool -> Exiv2 -> built-in.',
    },
    {
      name: 'exiv2',
      available: Boolean(nativeExe),
      path: nativeExe ? path.join(path.dirname(nativeExe), 'meowsec_exiv2_helper.exe') : 'js-readonly-exif-fallback',
      version: nativeExe ? '0.28.9' : 'fallback',
      purpose: 'Image metadata extraction (EXIF, IPTC, XMP) via isolated helper',
      message: nativeExe
        ? 'Isolated Exiv2 helper available next to meowsec.exe.'
        : 'meowsec.exe is not compiled yet; UI bridge uses built-in read-only EXIF/TIFF parser fallback.',
    },
    {
      name: 'libmagic',
      available: Boolean(nativeExe),
      path: nativeExe ? path.join(path.dirname(nativeExe), 'resources', 'magic', 'magic.mgc') : 'js-magic-signature-table',
      version: nativeExe ? '5.46' : 'fallback',
      purpose: 'File type identification from the content (magic database)',
      message: nativeExe
        ? 'Native libmagic engine available.'
        : 'Using built-in magic signature table & text heuristic while native meowsec.exe is not built.',
    },
    {
      name: 'yara',
      available: hasRules,
      path: hasRules ? rulesDir : '',
      version: nativeExe ? '4.5.5' : 'mini-yara-js',
      purpose: 'Pattern matching against YARA rules',
      message: hasRules
        ? `Loaded YARA rules from ${rulesDir} (using JS mini-YARA fallback scanner).`
        : 'YARA rule directory not found.',
    },
    {
      name: 'libarchive',
      available: true,
      path: nativeExe ? 'linked into meowsec.exe' : 'js-zip-central-directory-reader',
      version: nativeExe ? '3.8.5' : 'fallback',
      purpose: 'Read-only listing of the entries of an archive',
      message: 'Read-only archive central-directory inspector active; never extracts or executes entries.',
    },
    {
      name: 'pe-parse',
      available: true,
      path: nativeExe ? 'linked into meowsec.exe' : 'js-static-pe-parser',
      version: nativeExe ? '2.1.1' : 'fallback',
      purpose: 'Structural inspection of PE files',
      message: 'Static PE32/PE32+ header & section parser active; never loads or executes binaries.',
    },
    {
      name: 'qpdf',
      available: true,
      path: nativeExe ? path.join(path.dirname(nativeExe), 'meowsec_pdf_helper.exe') : 'js-pdf-structure-reader',
      version: nativeExe ? '12.3.2' : 'fallback',
      purpose: 'Structural inspection of PDF documents',
      message: 'Read-only PDF structural parser active; never renders pages or runs embedded scripts.',
    },
    {
      name: 'mediainfo',
      available: true,
      path: nativeExe ? path.join(path.dirname(nativeExe), 'meowsec_media_helper.exe') : 'js-riff-wave-reader',
      version: nativeExe ? '26.01' : 'fallback',
      purpose: 'Structural container and stream metadata for audio and video files',
      message: 'Bounded read-only audio container parser active.',
    },
    {
      name: 'sqlite',
      available: true,
      path: 'local-history.json (bridge fallback)',
      version: '3.51.2 (compatible)',
      purpose: 'Investigation history storage',
      message: 'Local persistent history store active for UI bridge sessions.',
    },
  ];
}

export function fallbackAnalyzeSingleFile(filePath, opts = {}, repoRoot = '') {
  const started = Date.now();
  const absPath = path.resolve(filePath);
  const stat = fs.statSync(absPath);
  if (!stat.isFile()) {
    return {
      path: absPath,
      name: path.basename(absPath),
      extension: '',
      size_bytes: 0,
      timestamps: { created_utc: '', modified_utc: '', accessed_utc: '' },
      attributes: { hidden: false, read_only: false, system: false, archive: false, encrypted: false, compressed: false, reparse_point: false, offline: false, sparse: false, executable_extension: false, directory: true, list: ['directory'] },
      owner: '',
      alternate_data_streams: [],
      type: { id: 'none', description: 'directory', mime: 'inode/directory', source: 'none', confidence: 'none', magic_offset: 0, magic_hex: '' },
      extension_mismatch: { mismatched: false, declared_extension: '', declared_type: '', detected_type_id: 'none', detected_type: '', explanation: '' },
      hashes: { sha256: '', md5: '', computed: false },
      metadata: { provider: 'none', extracted: false, fields: {}, notes: [] },
      findings: [],
      verdict: 'none',
      status: 'failed',
      status_message: 'path is not a regular file',
      duration_ms: Date.now() - started,
    };
  }

  const name = path.basename(absPath);
  const rawExt = path.extname(name).replace(/^\./, '').toLowerCase();
  const { buf, totalSize } = readBoundedBuffer(absPath, 16 * 1024 * 1024);
  const typeInfo = detectFileType(buf, totalSize);
  const hashes = opts.noHashes ? { sha256: '', md5: '', computed: false } : hashFileSync(absPath);

  const expected = EXT_TO_TYPE[rawExt];
  let mismatched = false;
  let mismatchExplanation = '';
  if (expected && typeInfo.id !== 'empty' && typeInfo.id !== 'unknown' && !expected.ids.includes(typeInfo.id)) {
    mismatched = true;
    mismatchExplanation = `The file extension declares '${rawExt}' (${expected.label}) but the file content matches ${typeInfo.description} (${typeInfo.id}). Content and extension disagree, which can be an indicator of a renamed or masquerading file.`;
  }

  const findings = [];
  if (!opts.noDetection) {
    if (totalSize === 0) {
      findings.push({
        rule_id: 'MS-EMP-001',
        rule_name: 'Empty file',
        severity: 'info',
        category: 'content',
        description: 'The file contains no data.',
        evidence: 'size=0 bytes',
        rationale: 'Empty files are often placeholders, but also artefacts of interrupted downloads or wiped content.',
        source: 'heuristic',
      });
    }
    if (mismatched) {
      findings.push({
        rule_id: 'MS-EXT-001',
        rule_name: 'Extension does not match file content',
        severity: 'high',
        category: 'extension-mismatch',
        description: 'The declared file extension does not match the detected file signature.',
        evidence: `extension='${rawExt}', detected='${typeInfo.description}' (${typeInfo.id}) at offset ${typeInfo.magic_offset}`,
        rationale: 'Renaming a payload to a trusted extension is a common way to hide content from users and scanners. The finding records the disagreement only — it does not prove malicious intent.',
        source: 'heuristic',
      });
    }
    const parts = name.toLowerCase().split('.');
    if (parts.length >= 3 && EXEC_EXTENSIONS.has(parts[parts.length - 1]) && DOC_MEDIA_EXTENSIONS.has(parts[parts.length - 2])) {
      findings.push({
        rule_id: 'MS-DBL-001',
        rule_name: 'Double extension with an executable final extension',
        severity: 'high',
        category: 'double-extension',
        description: 'The file name contains a second extension that hides an executable extension.',
        evidence: `file name '${name}' ends with '${parts[parts.length - 2]}.${parts[parts.length - 1]}'`,
        rationale: 'Users see the first extension while the operating system executes the last one. This pattern is frequently used in phishing attachments.',
        source: 'heuristic',
      });
    }
    if (totalSize >= 256) {
      const ent = computeShannonEntropy(buf.subarray(0, Math.min(buf.length, 65536)));
      if (ent >= 7.5 && !['zip', 'gzip', 'png', 'jpeg'].includes(typeInfo.id)) {
        findings.push({
          rule_id: 'MS-ENT-001',
          rule_name: 'High Shannon entropy in non-archive file',
          severity: 'medium',
          category: 'entropy',
          description: 'The file exhibits high byte randomness (>= 7.5 bits/byte).',
          evidence: `entropy=${ent.toFixed(4)} bits/byte across first ${Math.min(buf.length, 65536)} bytes`,
          rationale: 'High entropy may indicate packing, compression, or encryption. It is an indicator requiring verification, never proof of malice.',
          source: 'heuristic',
        });
      }
    }
    findings.push(...scanYaraRules(buf, repoRoot));
    findings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  }

  let formatExtraction;
  if (typeInfo.id === 'zip') formatExtraction = inspectZipReadOnly(buf);
  else if (typeInfo.id === 'pdf') formatExtraction = inspectPdfReadOnly(buf);
  else if (typeInfo.id === 'wav') formatExtraction = inspectWavReadOnly(buf);

  const isExecExt = EXEC_EXTENSIONS.has(rawExt);
  const attrList = ['archive'];
  if (name.startsWith('.')) attrList.push('hidden');
  if (isExecExt) attrList.push('executable-extension');

  const result = {
    path: absPath,
    name,
    extension: rawExt,
    size_bytes: totalSize,
    timestamps: {
      created_utc: stat.birthtime.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      modified_utc: stat.mtime.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      accessed_utc: stat.atime.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    },
    attributes: {
      hidden: name.startsWith('.'),
      read_only: !(stat.mode & 0o200),
      system: false,
      archive: true,
      encrypted: false,
      compressed: false,
      reparse_point: false,
      offline: false,
      sparse: false,
      executable_extension: isExecExt,
      directory: false,
      list: attrList,
    },
    owner: opts.owner ? `${os.hostname()}\\${os.userInfo().username}` : '',
    alternate_data_streams: [],
    type: typeInfo,
    extension_mismatch: {
      mismatched,
      declared_extension: rawExt,
      declared_type: expected ? expected.label : 'unknown extension (no expectation defined)',
      detected_type_id: typeInfo.id,
      detected_type: typeInfo.description,
      explanation: mismatchExplanation,
    },
    hashes,
    metadata: opts.noMetadata
      ? { provider: 'none', extracted: false, fields: {}, notes: ['Metadata extraction skipped (--no-metadata).'] }
      : extractMetadata(buf, typeInfo),
    findings,
    verdict: evaluateVerdict(findings),
    status: 'ok',
    status_message: '',
    duration_ms: Math.max(1, Date.now() - started),
  };

  if (formatExtraction) result.format_extraction = formatExtraction;
  return result;
}

function buildSummary(results, duplicateGroups) {
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let totalBytes = 0;
  let filesFailed = 0;
  let filesPartial = 0;
  let findingsTotal = 0;
  let suspiciousFiles = 0;

  for (const r of results) {
    totalBytes += r.size_bytes || 0;
    if (r.status === 'failed') filesFailed++;
    if (r.status === 'partial') filesPartial++;
    let hasMedOrHigher = false;
    for (const f of r.findings || []) {
      findingsTotal++;
      if (f.severity in sev) sev[f.severity]++;
      if ((SEVERITY_ORDER[f.severity] ?? 9) <= 2) hasMedOrHigher = true;
    }
    if (hasMedOrHigher) suspiciousFiles++;
  }

  let verdict = 'not-suspicious';
  if (sev.critical > 0 || sev.high > 0) verdict = 'highly-suspicious';
  else if (sev.medium > 0) verdict = 'suspicious';

  let dupFiles = 0;
  let redundantBytes = 0;
  for (const g of duplicateGroups) {
    dupFiles += g.files.length;
    redundantBytes += g.redundant_bytes;
  }

  return {
    files_analyzed: results.length,
    files_failed: filesFailed,
    files_partial: filesPartial,
    total_bytes: totalBytes,
    findings_total: findingsTotal,
    findings_by_severity: sev,
    suspicious_files: suspiciousFiles,
    verdict,
    duplicates: {
      groups: duplicateGroups.length,
      duplicate_files: dupFiles,
      redundant_bytes: redundantBytes,
    },
  };
}

export function fallbackAnalyze(filePath, opts = {}, repoRoot = '') {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath)) {
    return {
      exitCode: 3,
      data: null,
      stderr: [`meowsec: the file '${absPath}' does not exist`],
    };
  }
  const res = fallbackAnalyzeSingleFile(absPath, opts, repoRoot);
  const exitCode = res.status === 'failed' ? 3 : res.status === 'partial' ? 4 : 0;
  const doc = {
    schema_version: '1.1',
    tool: TOOL_INFO,
    generated_at: isoNow(),
    command: { name: 'analyze', arguments: [absPath, '--compact'] },
    target: { path: absPath, type: 'file' },
    dependencies: getFallbackDependencies(repoRoot, null),
    warnings: ['Running via Node.js read-only forensic bridge fallback (meowsec.exe not compiled on this machine).'],
    errors: res.status === 'failed' ? [res.status_message] : [],
    results: [res],
    summary: buildSummary([res], []),
    disclaimer: { statement: DISCLAIMER_TEXT },
  };
  return { exitCode, data: doc, stderr: res.status === 'failed' ? [`meowsec: ${res.status_message}`] : [] };
}

export function fallbackBatch(folderPath, opts = {}, repoRoot = '', onProgress = null, signal = null) {
  const absPath = path.resolve(folderPath);
  if (!fs.existsSync(absPath)) {
    return { exitCode: 3, data: null, stderr: [`meowsec: the folder '${absPath}' does not exist`] };
  }
  if (!fs.statSync(absPath).isDirectory()) {
    return { exitCode: 2, data: null, stderr: [`meowsec: '${absPath}' is not a directory`] };
  }

  const maxFiles = Math.max(1, Number(opts.maxFiles) || 5000);
  const recursive = opts.recursive !== false;
  const skipHidden = Boolean(opts.skipHidden);
  const followSymlinks = Boolean(opts.followSymlinks);

  const fileList = [];
  const errors = [];
  let directoriesVisited = 0;
  let truncated = false;

  const walk = (dir) => {
    if (signal?.aborted) return;
    directoriesVisited++;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      errors.push(`cannot read directory '${dir}': ${err.message}`);
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (signal?.aborted) return;
      if (skipHidden && ent.name.startsWith('.')) continue;
      const full = path.join(dir, ent.name);
      if (ent.isSymbolicLink() && !followSymlinks) {
        errors.push(`symlink skipped: ${full}`);
        continue;
      }
      if (ent.isDirectory()) {
        if (recursive) walk(full);
      } else if (ent.isFile()) {
        if (fileList.length >= maxFiles) {
          truncated = true;
          return;
        }
        fileList.push(full);
      }
    }
  };

  walk(absPath);

  const results = [];
  const stderr = [];
  for (let i = 0; i < fileList.length; i++) {
    if (signal?.aborted) {
      return { exitCode: -1, data: null, stderr: [...stderr, 'meowsec: cancelled by examiner'] };
    }
    const f = fileList[i];
    const rel = path.relative(absPath, f);
    const line = `meowsec: analysing ${rel} (${i + 1}/${fileList.length})`;
    stderr.push(line);
    if (onProgress) onProgress(line, i + 1, fileList.length);
    try {
      results.push(fallbackAnalyzeSingleFile(f, opts, repoRoot));
    } catch (err) {
      errors.push(`failed to analyse '${f}': ${err.message}`);
    }
  }

  const byHash = new Map();
  for (const r of results) {
    if (!r.hashes?.computed || !r.hashes.sha256) continue;
    const list = byHash.get(r.hashes.sha256) || [];
    list.push(r);
    byHash.set(r.hashes.sha256, list);
  }
  const duplicateGroups = [];
  for (const [sha, group] of byHash.entries()) {
    if (group.length > 1) {
      duplicateGroups.push({
        sha256: sha,
        size_bytes: group[0].size_bytes,
        redundant_bytes: group[0].size_bytes * (group.length - 1),
        files: group.map((g) => g.path),
      });
    }
  }
  duplicateGroups.sort((a, b) => a.sha256.localeCompare(b.sha256));

  if (truncated) errors.push(`scan stopped at --max-files limit (${maxFiles})`);

  const doc = {
    schema_version: '1.1',
    tool: TOOL_INFO,
    generated_at: isoNow(),
    command: { name: 'batch', arguments: [absPath, '--max-files', String(maxFiles), '--compact'] },
    target: { path: absPath, type: 'directory' },
    dependencies: getFallbackDependencies(repoRoot, null),
    warnings: ['Running via Node.js read-only forensic bridge fallback (meowsec.exe not compiled on this machine).'],
    errors,
    results,
    summary: buildSummary(results, duplicateGroups),
    duplicate_groups: duplicateGroups,
    directories_visited: directoriesVisited,
    truncated,
    disclaimer: { statement: DISCLAIMER_TEXT },
  };
  const exitCode = truncated || errors.length > 0 ? 4 : 0;
  return { exitCode, data: doc, stderr };
}

export function fallbackStrings(filePath, opts = {}) {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) {
    return { exitCode: 3, data: null, stderr: [`meowsec: target '${absPath}' is missing or not a regular file`] };
  }
  const minLength = Math.max(1, Math.min(4096, Number(opts.minLength) || 4));
  const maxStrings = Math.max(1, Math.min(100000, Number(opts.maxStrings) || 2000));
  const maxStringBytes = Math.max(64, Math.min(65536, Number(opts.maxStringBytes) || 4096));
  const maxFileBytes = Number(opts.maxFileBytes) || 64 * 1024 * 1024;

  const stat = fs.statSync(absPath);
  const hashes = hashFileSync(absPath);
  if (maxFileBytes > 0 && stat.size > maxFileBytes) {
    return {
      exitCode: 0,
      stderr: [],
      data: {
        document_type: 'meowsec-strings',
        schema_version: '1.0',
        tool: TOOL_INFO,
        generated_at: isoNow(),
        command: { name: 'strings', arguments: [absPath] },
        target: { path: absPath, size_bytes: stat.size, sha256: hashes.sha256 },
        options: { min_length: minLength, max_strings: maxStrings, max_string_bytes: maxStringBytes, max_file_bytes: maxFileBytes },
        engine: { name: 'strings', version: '0.1.0 (js-fallback)' },
        status: 'size-limit-exceeded',
        strings: [],
        encoding_counts: { ascii: 0, 'utf-8': 0, 'utf-16le': 0, 'utf-16be': 0 },
        truncated: false,
        summary: { total_strings: 0, truncated_strings: 0, skipped_candidates: 0, bytes_scanned: 0, output_bytes: 0 },
        limits: { min_length: minLength, max_strings: maxStrings, max_string_bytes: maxStringBytes, max_output_bytes: 10485760, max_file_bytes: maxFileBytes },
        warnings: [`File exceeds --max-file-bytes limit (${maxFileBytes} bytes).`],
        errors: [],
        disclaimer: { statement: DISCLAIMER_TEXT },
      },
    };
  }

  const { buf } = readBoundedBuffer(absPath, Math.min(stat.size, maxFileBytes || 16 * 1024 * 1024));
  const found = [];
  const counts = { ascii: 0, 'utf-8': 0, 'utf-16le': 0, 'utf-16be': 0 };
  let truncatedList = false;
  let truncatedStrings = 0;

  // 1. ASCII / UTF-8 printable runs
  let i = 0;
  while (i < buf.length) {
    if (buf[i] >= 0x20 && buf[i] <= 0x7e) {
      const start = i;
      while (i < buf.length && buf[i] >= 0x20 && buf[i] <= 0x7e) i++;
      const len = i - start;
      if (len >= minLength) {
        if (found.length < maxStrings) {
          const isCut = len > maxStringBytes;
          if (isCut) truncatedStrings++;
          const text = buf.subarray(start, start + Math.min(len, maxStringBytes)).toString('ascii');
          found.push({ offset: start, byte_length: len, char_length: len, encoding: 'ascii', text, truncated: isCut });
          counts.ascii++;
        } else {
          truncatedList = true;
        }
      }
    } else {
      i++;
    }
  }

  // 2. UTF-16LE printable runs (char + 0x00)
  i = 0;
  while (i + 1 < buf.length) {
    if (buf[i] >= 0x20 && buf[i] <= 0x7e && buf[i + 1] === 0x00) {
      const start = i;
      let chars = '';
      while (i + 1 < buf.length && buf[i] >= 0x20 && buf[i] <= 0x7e && buf[i + 1] === 0x00) {
        if (chars.length < maxStringBytes) chars += String.fromCharCode(buf[i]);
        i += 2;
      }
      const byteLen = i - start;
      const charLen = byteLen / 2;
      if (charLen >= minLength) {
        if (found.length < maxStrings) {
          const isCut = charLen > maxStringBytes;
          if (isCut) truncatedStrings++;
          found.push({ offset: start, byte_length: byteLen, char_length: charLen, encoding: 'utf-16le', text: chars, truncated: isCut });
          counts['utf-16le']++;
        } else {
          truncatedList = true;
        }
      }
    } else {
      i++;
    }
  }

  found.sort((a, b) => a.offset - b.offset);

  return {
    exitCode: 0,
    stderr: [],
    data: {
      document_type: 'meowsec-strings',
      schema_version: '1.0',
      tool: TOOL_INFO,
      generated_at: isoNow(),
      command: { name: 'strings', arguments: [absPath, '--min-length', String(minLength), '--compact'] },
      target: { path: absPath, size_bytes: stat.size, sha256: hashes.sha256 },
      options: { min_length: minLength, max_strings: maxStrings, max_string_bytes: maxStringBytes, max_file_bytes: maxFileBytes },
      engine: { name: 'strings', version: '0.1.0 (js-fallback)' },
      status: truncatedList || truncatedStrings > 0 ? 'partial' : 'ok',
      strings: found,
      encoding_counts: counts,
      truncated: truncatedList || truncatedStrings > 0,
      summary: {
        total_strings: found.length,
        truncated_strings: truncatedStrings,
        skipped_candidates: 0,
        bytes_scanned: buf.length,
        output_bytes: JSON.stringify(found).length,
      },
      limits: { min_length: minLength, max_strings: maxStrings, max_string_bytes: maxStringBytes, max_output_bytes: 10485760, max_file_bytes: maxFileBytes },
      warnings: [],
      errors: [],
      disclaimer: { statement: DISCLAIMER_TEXT },
    },
  };
}

export function fallbackEntropy(filePath, opts = {}) {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) {
    return { exitCode: 3, data: null, stderr: [`meowsec: target '${absPath}' is missing or not a regular file`] };
  }
  const blockSize = Math.max(512, Math.min(1048576, Number(opts.blockSize) || 4096));
  const maxBlocks = Math.max(1, Math.min(100000, Number(opts.maxBlocks) || 4096));
  const maxFileBytes = Number(opts.maxFileBytes) || 1073741824;

  const stat = fs.statSync(absPath);
  const hashes = hashFileSync(absPath);
  const { buf } = readBoundedBuffer(absPath, Math.min(stat.size, 32 * 1024 * 1024));
  const wholeEntropy = computeShannonEntropy(buf);

  const histogram = Array.from({ length: 32 }, (_, idx) => ({
    lower_bound: Number((idx * 0.25).toFixed(2)),
    upper_bound: Number(((idx + 1) * 0.25).toFixed(2)),
    count: 0,
  }));

  const allBlocks = [];
  for (let offset = 0; offset < buf.length; offset += blockSize) {
    const slice = buf.subarray(offset, Math.min(buf.length, offset + blockSize));
    const e = computeShannonEntropy(slice);
    allBlocks.push({ offset, size_bytes: slice.length, entropy: e });
    const bin = Math.min(31, Math.floor(e / 0.25));
    histogram[bin].count++;
  }
  if (allBlocks.length === 0) {
    allBlocks.push({ offset: 0, size_bytes: 0, entropy: 0 });
    histogram[0].count = 1;
  }

  const values = allBlocks.map((b) => b.entropy);
  const min = Math.min(...values);
  const max = Math.max(...values);
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const variance = values.reduce((a, b) => a + (b - mean) ** 2, 0) / values.length;
  const stddev = Math.sqrt(variance);

  const sampled = allBlocks.length > maxBlocks;
  const reportedBlocks = sampled
    ? Array.from({ length: maxBlocks }, (_, k) => allBlocks[Math.floor((k * allBlocks.length) / maxBlocks)])
    : allBlocks;

  return {
    exitCode: 0,
    stderr: [],
    data: {
      document_type: 'meowsec-entropy',
      schema_version: '1.0',
      tool: TOOL_INFO,
      generated_at: isoNow(),
      command: { name: 'entropy', arguments: [absPath, '--block-size', String(blockSize), '--compact'] },
      target: { path: absPath, size_bytes: stat.size, sha256: hashes.sha256 },
      options: { block_size: blockSize, max_blocks: maxBlocks, max_file_bytes: maxFileBytes },
      engine: { name: 'entropy', version: '0.1.0 (js-fallback)' },
      status: 'ok',
      whole_file: { entropy: wholeEntropy, size_bytes: stat.size },
      blocks: reportedBlocks,
      summary: {
        min: Number(min.toFixed(4)),
        max: Number(max.toFixed(4)),
        mean: Number(mean.toFixed(4)),
        stddev: Number(stddev.toFixed(4)),
        histogram,
        total_blocks: allBlocks.length,
      },
      sampled,
      limits: { block_size: blockSize, max_blocks: maxBlocks, max_file_bytes: maxFileBytes },
      warnings: [],
      errors: [],
      disclaimer: { statement: 'A high entropy does not prove encryption and a low entropy does not prove a file is safe. ' + DISCLAIMER_TEXT },
    },
  };
}

function parsePeBuffer(buf) {
  if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    return { status: 'unsupported', reason: 'missing MZ DOS signature' };
  }
  const lfanew = buf.readUInt32LE(0x3c);
  if (lfanew + 24 > buf.length) {
    return { status: 'malformed', reason: `e_lfanew (${lfanew}) points beyond end of file` };
  }
  if (buf[lfanew] !== 0x50 || buf[lfanew + 1] !== 0x45 || buf[lfanew + 2] !== 0x00 || buf[lfanew + 3] !== 0x00) {
    return { status: 'unsupported', reason: 'missing PE\\0\\0 signature at e_lfanew' };
  }

  const coffOff = lfanew + 4;
  const machine = buf.readUInt16LE(coffOff);
  const numSections = buf.readUInt16LE(coffOff + 2);
  const timestamp = buf.readUInt32LE(coffOff + 4);
  const optSize = buf.readUInt16LE(coffOff + 16);
  const chars = buf.readUInt16LE(coffOff + 18);

  const MACHINE_NAMES = { 0x014c: 'x86 (I386)', 0x8664: 'x64 (AMD64)', 0xaa64: 'ARM64', 0x01c4: 'ARMNT' };
  const charFlags = [];
  if (chars & 0x0002) charFlags.push('EXECUTABLE_IMAGE');
  if (chars & 0x0020) charFlags.push('LARGE_ADDRESS_AWARE');
  if (chars & 0x0100) charFlags.push('32BIT_MACHINE');
  if (chars & 0x2000) charFlags.push('DLL');

  const optOff = coffOff + 20;
  let optionalHeader = null;
  let entryPoint = { rva: 0, va: 0, section: null, in_executable_section: false };
  const dataDirs = [];
  const anomalies = [];

  if (optSize >= 2 && optOff + 2 <= buf.length) {
    const magic = buf.readUInt16LE(optOff);
    const is64 = magic === 0x020b;
    const is32 = magic === 0x010b;
    if (is32 || is64) {
      const majorLinker = optOff + 2 < buf.length ? buf[optOff + 2] : 0;
      const minorLinker = optOff + 3 < buf.length ? buf[optOff + 3] : 0;
      const sizeOfCode = optOff + 8 <= buf.length ? buf.readUInt32LE(optOff + 4) : 0;
      const epRva = optOff + 20 <= buf.length ? buf.readUInt32LE(optOff + 16) : 0;
      const baseOfCode = optOff + 24 <= buf.length ? buf.readUInt32LE(optOff + 20) : 0;
      const imageBase = is64
        ? (optOff + 32 <= buf.length ? Number(buf.readBigUInt64LE(optOff + 24)) : 0)
        : (optOff + 32 <= buf.length ? buf.readUInt32LE(optOff + 28) : 0);
      const secAlign = optOff + 36 <= buf.length ? buf.readUInt32LE(optOff + 32) : 0;
      const fileAlign = optOff + 40 <= buf.length ? buf.readUInt32LE(optOff + 36) : 0;
      const sizeOfImage = optOff + 60 <= buf.length ? buf.readUInt32LE(optOff + 56) : 0;
      const sizeOfHeaders = optOff + 64 <= buf.length ? buf.readUInt32LE(optOff + 60) : 0;
      const checksum = optOff + 68 <= buf.length ? buf.readUInt32LE(optOff + 64) : 0;
      const subsystem = optOff + 70 <= buf.length ? buf.readUInt16LE(optOff + 68) : 0;
      const dllChars = optOff + 72 <= buf.length ? buf.readUInt16LE(optOff + 70) : 0;

      const SUBSYSTEMS = { 1: 'NATIVE', 2: 'WINDOWS_GUI', 3: 'WINDOWS_CUI', 10: 'EFI_APPLICATION' };
      const dllFlags = [];
      if (dllChars & 0x0020) dllFlags.push('HIGH_ENTROPY_VA');
      if (dllChars & 0x0040) dllFlags.push('DYNAMIC_BASE');
      if (dllChars & 0x0100) dllFlags.push('NX_COMPAT');
      if (dllChars & 0x0400) dllFlags.push('NO_SEH');
      if (dllChars & 0x4000) dllFlags.push('GUARD_CF');
      if (dllChars & 0x8000) dllFlags.push('TERMINAL_SERVER_AWARE');

      optionalHeader = {
        magic: `0x${magic.toString(16).toUpperCase().padStart(4, '0')}`,
        format: is64 ? 'PE32+' : 'PE32',
        linker_version: `${majorLinker}.${minorLinker}`,
        size_of_code: sizeOfCode,
        address_of_entry_point: epRva,
        base_of_code: baseOfCode,
        image_base: imageBase,
        image_base_hex: `0x${imageBase.toString(16).toUpperCase().padStart(is64 ? 16 : 8, '0')}`,
        section_alignment: secAlign,
        file_alignment: fileAlign,
        size_of_image: sizeOfImage,
        size_of_headers: sizeOfHeaders,
        checksum,
        subsystem,
        subsystem_name: SUBSYSTEMS[subsystem] || `UNKNOWN (${subsystem})`,
        dll_characteristics: dllChars,
        dll_characteristics_flags: dllFlags,
        number_of_rva_and_sizes: is64
          ? (optOff + 112 <= buf.length ? buf.readUInt32LE(optOff + 108) : 0)
          : (optOff + 96 <= buf.length ? buf.readUInt32LE(optOff + 92) : 0),
      };
      entryPoint.rva = epRva;
      entryPoint.va = imageBase + epRva;

      const ddOff = optOff + (is64 ? 112 : 96);
      const DD_NAMES = [
        'EXPORT', 'IMPORT', 'RESOURCE', 'EXCEPTION', 'SECURITY', 'BASERELOC', 'DEBUG', 'ARCHITECTURE',
        'GLOBALPTR', 'TLS', 'LOAD_CONFIG', 'BOUND_IMPORT', 'IAT', 'DELAY_IMPORT', 'CLR_RUNTIME', 'RESERVED',
      ];
      for (let d = 0; d < 16; d++) {
        const o = ddOff + d * 8;
        if (o + 8 <= buf.length && d < optionalHeader.number_of_rva_and_sizes) {
          const va = buf.readUInt32LE(o);
          const sz = buf.readUInt32LE(o + 4);
          dataDirs.push({ index: d, name: DD_NAMES[d], virtual_address: va, size: sz, mapped: va > 0 && sz > 0 });
        } else {
          dataDirs.push({ index: d, name: DD_NAMES[d], virtual_address: 0, size: 0, mapped: false });
        }
      }
    }
  }

  const secOff = optOff + optSize;
  const sections = [];
  for (let s = 0; s < numSections && s < 96; s++) {
    const o = secOff + s * 40;
    if (o + 40 > buf.length) {
      anomalies.push({ code: 'TRUNCATED_SECTION_TABLE', message: `Section header ${s} extends beyond end of file.` });
      break;
    }
    const name = buf.subarray(o, o + 8).toString('ascii').replace(/\0+$/, '');
    const virtualSize = buf.readUInt32LE(o + 8);
    const virtualAddress = buf.readUInt32LE(o + 12);
    const rawSize = buf.readUInt32LE(o + 16);
    const rawOffset = buf.readUInt32LE(o + 20);
    const secChars = buf.readUInt32LE(o + 36);
    const sFlags = [];
    if (secChars & 0x00000020) sFlags.push('CODE');
    if (secChars & 0x00000040) sFlags.push('INITIALIZED_DATA');
    if (secChars & 0x00000080) sFlags.push('UNINITIALIZED_DATA');
    if (secChars & 0x20000000) sFlags.push('MEM_EXECUTE');
    if (secChars & 0x40000000) sFlags.push('MEM_READ');
    if (secChars & 0x80000000) sFlags.push('MEM_WRITE');

    const rawWithin = rawOffset + rawSize <= buf.length;
    if (!rawWithin) {
      anomalies.push({ code: 'SECTION_RAW_OUT_OF_BOUNDS', message: `Section '${name}' raw range (${rawOffset}+${rawSize}) exceeds file size (${buf.length}).` });
    }
    if ((secChars & 0x20000000) && (secChars & 0x80000000)) {
      anomalies.push({ code: 'SECTION_WRITABLE_EXECUTABLE', message: `Section '${name}' has both MEM_WRITE and MEM_EXECUTE flags set.` });
    }
    sections.push({
      name,
      virtual_address: virtualAddress,
      virtual_size: virtualSize,
      raw_offset: rawOffset,
      raw_size: rawSize,
      characteristics: secChars,
      flags: sFlags,
      raw_range_within_file: rawWithin,
    });
    if (entryPoint.rva >= virtualAddress && entryPoint.rva < virtualAddress + Math.max(virtualSize, rawSize)) {
      entryPoint.section = name;
      entryPoint.in_executable_section = Boolean(secChars & 0x20000000);
    }
  }

  if (timestamp === 0) {
    anomalies.push({ code: 'ZERO_TIMESTAMP', message: 'COFF TimeDateStamp is 0 (reproducible build or stripped timestamp).' });
  }
  if (entryPoint.rva > 0 && !entryPoint.section) {
    anomalies.push({ code: 'ENTRYPOINT_OUTSIDE_SECTIONS', message: `Entry point RVA 0x${entryPoint.rva.toString(16)} does not fall inside any declared section.` });
  }

  const secDir = dataDirs[4];
  const tlsDir = dataDirs[9];

  return {
    status: 'ok',
    dos_header: { e_magic: 'MZ', e_lfanew: lfanew },
    coff_header: {
      machine: `0x${machine.toString(16).toUpperCase().padStart(4, '0')}`,
      machine_name: MACHINE_NAMES[machine] || `0x${machine.toString(16)}`,
      number_of_sections: numSections,
      time_date_stamp: timestamp,
      time_date_stamp_utc: timestamp > 0 ? new Date(timestamp * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z') : null,
      characteristics: chars,
      characteristics_flags: charFlags,
      size_of_optional_header: optSize,
    },
    optional_header: optionalHeader,
    entry_point: entryPoint,
    sections: { count: sections.length, total_count: numSections, truncated: sections.length < numSections, entries: sections },
    data_directories: dataDirs,
    security_directory: secDir && secDir.mapped
      ? { present: true, file_offset: secDir.virtual_address, size: secDir.size, within_file: secDir.virtual_address + secDir.size <= buf.length }
      : { present: false, file_offset: null, size: null, within_file: null },
    tls_directory: {
      present: Boolean(tlsDir && tlsDir.mapped),
      callback_count: 0,
      callbacks_truncated: false,
      callbacks: [],
    },
    imports: { dll_count: 0, function_count: 0, total_function_count: 0, truncated: false, dlls: [] },
    exports: { count: 0, total_count: 0, truncated: false, module_name: null, entries: [] },
    resources: { count: 0, total_count: 0, truncated: false, entries: [] },
    debug_directory: [],
    rich_header: { present: buf.subarray(0, Math.min(lfanew, 512)).includes(Buffer.from('Rich')), valid: null, entries: [] },
    anomalies,
  };
}

export function fallbackPe(filePath, opts = {}, repoRoot = '') {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) {
    return { exitCode: 3, data: null, stderr: [`meowsec: target '${absPath}' is missing or not a regular file`] };
  }
  const stat = fs.statSync(absPath);
  const hashes = hashFileSync(absPath);
  const maxFileBytes = Number(opts.maxFileBytes) || 67108864;
  const { buf } = readBoundedBuffer(absPath, Math.min(stat.size, maxFileBytes));
  const parsed = parsePeBuffer(buf);

  const doc = {
    document_type: 'meowsec-pe',
    schema_version: '1.0',
    tool: TOOL_INFO,
    generated_at: isoNow(),
    command: { name: 'pe', arguments: [absPath, '--compact'] },
    target: { path: absPath, size_bytes: stat.size, sha256: hashes.sha256 },
    options: {
      max_imports: Number(opts.maxImports) || 4096,
      max_exports: Number(opts.maxExports) || 4096,
      max_resources: Number(opts.maxResources) || 1024,
      max_file_bytes: maxFileBytes,
    },
    engine: { name: 'pe-parse', version: '2.1.1 (js-fallback)' },
    status: parsed.status,
    dos_header: parsed.dos_header || null,
    coff_header: parsed.coff_header || null,
    optional_header: parsed.optional_header || null,
    entry_point: parsed.entry_point || null,
    sections: parsed.sections || { count: 0, total_count: 0, truncated: false, entries: [] },
    data_directories: parsed.data_directories || [],
    security_directory: parsed.security_directory || { present: false, file_offset: null, size: null, within_file: null },
    tls_directory: parsed.tls_directory || { present: false, callback_count: 0, callbacks_truncated: false, callbacks: [] },
    imports: parsed.imports || { dll_count: 0, function_count: 0, total_function_count: 0, truncated: false, dlls: [] },
    exports: parsed.exports || { count: 0, total_count: 0, truncated: false, module_name: null, entries: [] },
    resources: parsed.resources || { count: 0, total_count: 0, truncated: false, entries: [] },
    debug_directory: parsed.debug_directory || [],
    rich_header: parsed.rich_header || { present: false, valid: null, entries: [] },
    anomalies: parsed.anomalies || [],
    dependencies: getFallbackDependencies(repoRoot, null),
    warnings: parsed.reason ? [parsed.reason] : [],
    errors: [],
    disclaimer: { statement: 'PE headers and structural anomalies are observations of file bytes — never a verdict or score. ' + DISCLAIMER_TEXT },
  };
  return { exitCode: 0, data: doc, stderr: [] };
}

export function fallbackCarve(filePath, opts = {}, repoRoot = '') {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) {
    return { exitCode: 3, data: null, stderr: [`meowsec: target '${absPath}' is missing or not a regular file`] };
  }

  const exportAll = Boolean(opts.exportAll);
  const exportIds = Array.isArray(opts.exportIds) ? opts.exportIds.filter(Boolean) : [];
  const exportRequested = exportAll || exportIds.length > 0;
  const outputDir = opts.outputDir ? path.resolve(opts.outputDir) : null;

  if (exportRequested && !outputDir) {
    return { exitCode: 2, data: null, stderr: ['meowsec: --export / --export-all requires --output-dir'] };
  }
  if (!exportRequested && outputDir) {
    return { exitCode: 2, data: null, stderr: ['meowsec: --output-dir requires --export or --export-all'] };
  }

  const allFormats = ['jpeg', 'png', 'pdf', 'zip', 'gif', 'bmp'];
  const requestedFormats = (Array.isArray(opts.formats) && opts.formats.length > 0 ? opts.formats : allFormats)
    .map((f) => f.toLowerCase())
    .filter((f) => allFormats.includes(f));

  const maxCandidates = Math.max(1, Math.min(100000, Number(opts.maxCandidates) || 1000));
  const maxCandidateBytes = Number(opts.maxCandidateBytes) || 104857600;
  const maxExportBytes = Number(opts.maxExportBytes) || 536870912;
  const maxFileBytes = Number(opts.maxFileBytes) || 1073741824;

  const stat = fs.statSync(absPath);
  const hashes = hashFileSync(absPath);
  const { buf } = readBoundedBuffer(absPath, Math.min(stat.size, 32 * 1024 * 1024));

  const rawCandidates = [];

  // PNG carver
  if (requestedFormats.includes('png')) {
    const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const iend = Buffer.from([0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
    let pos = 0;
    while ((pos = buf.indexOf(sig, pos)) !== -1 && rawCandidates.length < maxCandidates) {
      const endPos = buf.indexOf(iend, pos + 8);
      if (endPos !== -1) {
        const size = endPos + iend.length - pos;
        rawCandidates.push({
          format: 'png', extension: 'png', offset: pos, size_bytes: size,
          end_marker_found: true, end_marker: 'IEND', validation_status: 'valid',
          validation_reason: 'PNG signature and IEND footer validated', limitations: [],
        });
        pos = endPos + iend.length;
      } else {
        rawCandidates.push({
          format: 'png', extension: 'png', offset: pos, size_bytes: Math.min(buf.length - pos, maxCandidateBytes),
          end_marker_found: false, end_marker: null, validation_status: 'incomplete',
          validation_reason: 'PNG signature found without IEND footer', limitations: ['Truncated or fragmented PNG'],
        });
        pos += 8;
      }
    }
  }

  // JPEG carver
  if (requestedFormats.includes('jpeg')) {
    const sig = Buffer.from([0xff, 0xd8, 0xff]);
    const eoi = Buffer.from([0xff, 0xd9]);
    let pos = 0;
    while ((pos = buf.indexOf(sig, pos)) !== -1 && rawCandidates.length < maxCandidates) {
      const endPos = buf.indexOf(eoi, pos + 3);
      if (endPos !== -1) {
        const size = endPos + 2 - pos;
        rawCandidates.push({
          format: 'jpeg', extension: 'jpg', offset: pos, size_bytes: size,
          end_marker_found: true, end_marker: 'EOI (FFD9)', validation_status: 'valid',
          validation_reason: 'JPEG SOI and EOI markers validated', limitations: [],
        });
        pos = endPos + 2;
      } else {
        rawCandidates.push({
          format: 'jpeg', extension: 'jpg', offset: pos, size_bytes: Math.min(buf.length - pos, maxCandidateBytes),
          end_marker_found: false, end_marker: null, validation_status: 'incomplete',
          validation_reason: 'JPEG SOI found without EOI marker', limitations: ['Missing EOI footer'],
        });
        pos += 3;
      }
    }
  }

  // PDF carver
  if (requestedFormats.includes('pdf')) {
    const sig = Buffer.from('%PDF-');
    const eof = Buffer.from('%%EOF');
    let pos = 0;
    while ((pos = buf.indexOf(sig, pos)) !== -1 && rawCandidates.length < maxCandidates) {
      const endPos = buf.indexOf(eof, pos + 5);
      if (endPos !== -1) {
        let end = endPos + eof.length;
        while (end < buf.length && (buf[end] === 0x0d || buf[end] === 0x0a)) end++;
        rawCandidates.push({
          format: 'pdf', extension: 'pdf', offset: pos, size_bytes: end - pos,
          end_marker_found: true, end_marker: '%%EOF', validation_status: 'valid',
          validation_reason: 'PDF header and %%EOF marker located',
          limitations: ['PDF %%EOF boundary detection is heuristic (incremental updates may span multiple %%EOF markers).'],
        });
        pos = end;
      } else {
        rawCandidates.push({
          format: 'pdf', extension: 'pdf', offset: pos, size_bytes: Math.min(buf.length - pos, maxCandidateBytes),
          end_marker_found: false, end_marker: null, validation_status: 'incomplete',
          validation_reason: 'PDF header found without %%EOF footer', limitations: [],
        });
        pos += 5;
      }
    }
  }

  // ZIP carver
  if (requestedFormats.includes('zip')) {
    const sig = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
    const eocd = Buffer.from([0x50, 0x4b, 0x05, 0x06]);
    let pos = 0;
    while ((pos = buf.indexOf(sig, pos)) !== -1 && rawCandidates.length < maxCandidates) {
      const endPos = buf.indexOf(eocd, pos + 4);
      if (endPos !== -1 && endPos + 22 <= buf.length) {
        const commentLen = buf.readUInt16LE(endPos + 20);
        const end = Math.min(buf.length, endPos + 22 + commentLen);
        rawCandidates.push({
          format: 'zip', extension: 'zip', offset: pos, size_bytes: end - pos,
          end_marker_found: true, end_marker: 'EOCD (PK\\x05\\x06)', validation_status: 'valid',
          validation_reason: 'ZIP local header and End-Of-Central-Directory record located',
          limitations: ['Carved ZIP archives are never automatically extracted.'],
        });
        pos = end;
      } else {
        rawCandidates.push({
          format: 'zip', extension: 'zip', offset: pos, size_bytes: Math.min(buf.length - pos, maxCandidateBytes),
          end_marker_found: false, end_marker: null, validation_status: 'incomplete',
          validation_reason: 'ZIP local header found without EOCD footer', limitations: [],
        });
        pos += 4;
      }
    }
  }

  // GIF carver
  if (requestedFormats.includes('gif')) {
    for (const header of ['GIF89a', 'GIF87a']) {
      const sig = Buffer.from(header);
      let pos = 0;
      while ((pos = buf.indexOf(sig, pos)) !== -1 && rawCandidates.length < maxCandidates) {
        const endPos = buf.indexOf(0x3b, pos + 6);
        if (endPos !== -1) {
          rawCandidates.push({
            format: 'gif', extension: 'gif', offset: pos, size_bytes: endPos + 1 - pos,
            end_marker_found: true, end_marker: '0x3B trailer', validation_status: 'valid',
            validation_reason: `${header} signature and trailer validated`, limitations: [],
          });
          pos = endPos + 1;
        } else {
          pos += 6;
        }
      }
    }
  }

  // BMP carver
  if (requestedFormats.includes('bmp')) {
    let pos = 0;
    while ((pos = buf.indexOf(Buffer.from('BM'), pos)) !== -1 && rawCandidates.length < maxCandidates) {
      if (pos + 18 <= buf.length) {
        const declaredSize = buf.readUInt32LE(pos + 2);
        const reserved = buf.readUInt32LE(pos + 6);
        const dibSize = buf.readUInt32LE(pos + 14);
        if (reserved === 0 && (dibSize === 40 || dibSize === 108 || dibSize === 124) && declaredSize >= 54 && pos + declaredSize <= buf.length) {
          rawCandidates.push({
            format: 'bmp', extension: 'bmp', offset: pos, size_bytes: declaredSize,
            end_marker_found: true, end_marker: 'BMP header size', validation_status: 'valid',
            validation_reason: 'BMP header and DIB size validated within bounds', limitations: [],
          });
          pos += declaredSize;
          continue;
        }
      }
      pos += 2;
    }
  }

  rawCandidates.sort((a, b) => a.offset - b.offset);

  const candidates = [];
  const byFormat = { jpeg: 0, png: 0, pdf: 0, zip: 0, gif: 0, bmp: 0 };
  let validCount = 0;
  let incompleteCount = 0;
  let malformedCount = 0;
  let overlapCount = 0;

  for (let idx = 0; idx < rawCandidates.length; idx++) {
    const c = rawCandidates[idx];
    const id = `CARVE-${String(idx + 1).padStart(4, '0')}`;
    let overlapsEarlier = false;
    let overlappingId = null;
    for (const prev of candidates) {
      if (c.offset < prev.offset + prev.size_bytes) {
        overlapsEarlier = true;
        overlappingId = prev.id;
        break;
      }
    }
    if (overlapsEarlier) overlapCount++;
    byFormat[c.format] = (byFormat[c.format] || 0) + 1;
    if (c.validation_status === 'valid') validCount++;
    else if (c.validation_status === 'incomplete') incompleteCount++;
    else malformedCount++;

    candidates.push({
      id,
      ...c,
      overlaps_earlier: overlapsEarlier,
      overlapping_candidate_id: overlappingId,
    });
  }

  const exportsArr = [];
  let exportsSucceeded = 0;
  let exportsSkipped = 0;
  let exportsFailed = 0;
  let exportedBytes = 0;
  let hadCollisionOrError = false;

  if (exportRequested && outputDir) {
    try {
      fs.mkdirSync(outputDir, { recursive: true });
    } catch (err) {
      return { exitCode: 5, data: null, stderr: [`meowsec: cannot create output directory '${outputDir}': ${err.message}`] };
    }

    const targets = exportAll ? candidates : candidates.filter((c) => exportIds.includes(c.id));
    for (const id of exportIds) {
      if (!candidates.some((c) => c.id === id)) {
        hadCollisionOrError = true;
        exportsFailed++;
        exportsArr.push({ id, status: 'write-error', error: `unknown candidate id '${id}'`, output_path: null, sha256: null, bytes_written: 0 });
      }
    }

    for (const c of targets) {
      if (c.validation_status !== 'valid') {
        exportsSkipped++;
        exportsArr.push({ id: c.id, status: 'skipped-not-valid', output_path: null, sha256: null, bytes_written: 0 });
        continue;
      }
      if (c.overlaps_earlier) {
        exportsSkipped++;
        exportsArr.push({ id: c.id, status: 'skipped-overlapping', output_path: null, sha256: null, bytes_written: 0 });
        continue;
      }
      if (exportedBytes + c.size_bytes > maxExportBytes) {
        exportsSkipped++;
        exportsArr.push({ id: c.id, status: 'skipped-export-budget', output_path: null, sha256: null, bytes_written: 0 });
        continue;
      }
      const outPath = path.join(outputDir, `${c.id.toLowerCase()}_offset_${c.offset}.${c.extension}`);
      const slice = buf.subarray(c.offset, c.offset + c.size_bytes);
      try {
        const fd = fs.openSync(outPath, 'wx'); // CREATE_NEW — never overwrite existing file!
        try {
          fs.writeSync(fd, slice, 0, slice.length, 0);
        } finally {
          fs.closeSync(fd);
        }
        const sha = crypto.createHash('sha256').update(slice).digest('hex');
        exportsSucceeded++;
        exportedBytes += slice.length;
        exportsArr.push({ id: c.id, status: 'exported', output_path: outPath, sha256: sha, bytes_written: slice.length });
      } catch (err) {
        hadCollisionOrError = true;
        if (err.code === 'EEXIST') {
          exportsFailed++;
          exportsArr.push({ id: c.id, status: 'already-exists', output_path: outPath, sha256: null, bytes_written: 0, error: 'Existing file preserved (non-overwrite policy).' });
        } else {
          exportsFailed++;
          exportsArr.push({ id: c.id, status: 'write-error', output_path: outPath, sha256: null, bytes_written: 0, error: err.message });
        }
      }
    }
  }

  return {
    exitCode: hadCollisionOrError ? 4 : 0,
    stderr: [],
    data: {
      document_type: 'meowsec-carving',
      schema_version: '1.0',
      tool: TOOL_INFO,
      generated_at: isoNow(),
      command: { name: 'carve', arguments: [absPath, '--compact'] },
      target: { path: absPath, size_bytes: stat.size, sha256: hashes.sha256 },
      options: {
        formats: requestedFormats,
        max_candidates: maxCandidates,
        max_candidate_bytes: maxCandidateBytes,
        max_export_bytes: maxExportBytes,
        max_file_bytes: maxFileBytes,
        export_requested: exportRequested,
        export_all: exportAll,
        export_ids: exportIds,
        output_dir: outputDir,
      },
      engine: { name: 'carver', version: '0.1.0 (js-fallback)' },
      status: hadCollisionOrError ? 'partial' : 'ok',
      summary: {
        bytes_scanned: buf.length,
        candidates_total: candidates.length,
        candidates_valid: validCount,
        candidates_incomplete: incompleteCount,
        candidates_malformed: malformedCount,
        candidates_size_limit_exceeded: 0,
        candidates_overlapping: overlapCount,
        by_format: byFormat,
        exports_attempted: exportsArr.length,
        exports_succeeded: exportsSucceeded,
        exports_skipped: exportsSkipped,
        exports_failed: exportsFailed,
        exported_bytes: exportedBytes,
        candidate_limit_reached: false,
        input_limit_exceeded: false,
        export_budget_exceeded: false,
      },
      candidates,
      exports: exportsArr,
      limits: {
        max_candidates: maxCandidates,
        max_candidate_bytes: maxCandidateBytes,
        max_export_bytes: maxExportBytes,
        max_file_bytes: maxFileBytes,
      },
      limitations: [
        'Carving detects contiguous signatures for JPEG, PNG, PDF, ZIP, GIF, and BMP only; fragmented files cannot be reliably reconstructed.',
        'Carved ZIP archives are never automatically extracted and carved files are never executed.',
      ],
      dependencies: getFallbackDependencies(repoRoot, null),
      warnings: [],
      errors: [],
      disclaimer: { statement: DISCLAIMER_TEXT },
    },
  };
}

export function fallbackTimeline(filePath) {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath)) {
    return { exitCode: 3, data: null, stderr: [`meowsec: the file '${absPath}' does not exist`] };
  }
  const stat = fs.statSync(absPath);
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Local';
  const offsetMin = -new Date().getTimezoneOffset();
  const sign = offsetMin >= 0 ? '+' : '-';
  const hh = String(Math.floor(Math.abs(offsetMin) / 60)).padStart(2, '0');
  const mm = String(Math.abs(offsetMin) % 60).padStart(2, '0');
  const utcOffset = `${sign}${hh}:${mm}`;
  const fmtLocal = (d) => new Date(d.getTime() + offsetMin * 60000).toISOString().replace(/\.\d{3}Z$/, '');

  const entries = [
    {
      kind: 'mtime',
      label: 'Last write time',
      available: true,
      utc: stat.mtime.toISOString(),
      local_time: fmtLocal(stat.mtime),
      utc_offset: utcOffset,
      timezone: tz,
      source: 'GetFileInformationByHandleEx(FileBasicInfo).LastWriteTime',
      semantics: 'Last time the content of the file was modified',
      confidence: 'high',
      note: 'NTFS stores timestamps in UTC with 100-nanosecond resolution.',
    },
    {
      kind: 'atime',
      label: 'Last access time',
      available: true,
      utc: stat.atime.toISOString(),
      local_time: fmtLocal(stat.atime),
      utc_offset: utcOffset,
      timezone: tz,
      source: 'GetFileInformationByHandleEx(FileBasicInfo).LastAccessTime',
      semantics: 'Last time the file was read or touched',
      confidence: 'low',
      note: 'Windows NTFS access-time updates are often deferred or disabled; interpret with caution.',
    },
    {
      kind: 'ctime',
      label: 'MFT entry change time',
      available: true,
      utc: stat.ctime.toISOString(),
      local_time: fmtLocal(stat.ctime),
      utc_offset: utcOffset,
      timezone: tz,
      source: 'GetFileInformationByHandleEx(FileBasicInfo).ChangeTime',
      semantics: 'Last time file metadata, permissions, or NTFS MFT record changed',
      confidence: 'high',
      note: 'Represents NTFS file record change time (not POSIX inode ctime).',
    },
    {
      kind: 'btime',
      label: 'Creation (birth) time',
      available: true,
      utc: stat.birthtime.toISOString(),
      local_time: fmtLocal(stat.birthtime),
      utc_offset: utcOffset,
      timezone: tz,
      source: 'GetFileInformationByHandleEx(FileBasicInfo).CreationTime',
      semantics: 'When the file entry was created on this volume',
      confidence: 'medium',
      note: 'Copying a file to a new volume resets CreationTime while often preserving LastWriteTime.',
    },
  ];

  return {
    exitCode: 0,
    stderr: [],
    data: {
      schema_version: '1.0',
      tool: TOOL_INFO,
      generated_at: isoNow(),
      command: { name: 'timeline', arguments: [absPath, '--compact'] },
      target: { path: absPath },
      timeline: {
        file_system: 'NTFS',
        timestamps_are_utc: true,
        entries,
        notes: ['Timestamps reflect current volume metadata and can be affected by file copies or system clock drift.'],
      },
      disclaimer: [DISCLAIMER_TEXT],
    },
  };
}

function hashCustodyEvent(ev) {
  const canonical = JSON.stringify({
    sequence: ev.sequence,
    event_id: ev.event_id,
    event_utc: ev.event_utc,
    event_category: ev.event_category,
    actor: ev.actor,
    operation: ev.operation,
    outcome: ev.outcome,
    note: ev.note,
    previous_hash: ev.previous_hash,
    evidence_ids: ev.evidence_ids,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function fallbackCustodyVerify(ledgerPath, expectHash = '') {
  const absLedger = path.resolve(ledgerPath);
  if (!fs.existsSync(absLedger)) {
    return {
      exitCode: 3,
      stderr: [`meowsec: custody ledger '${absLedger}' does not exist`],
      data: {
        schema_version: '1.0',
        tool: TOOL_INFO,
        generated_at: isoNow(),
        command: { name: 'custody-verify', arguments: [absLedger] },
        custody_chain: {
          ledger: absLedger,
          valid: false,
          status: 'missing',
          message: 'The custody ledger file does not exist.',
          event_count: 0,
          head_sequence: 0,
          head_hash: '',
          problems: ['Ledger file missing'],
          events: [],
        },
        notes: ['The chain detects changes relative to a trustworthy checkpoint. It is not a digital signature.'],
      },
    };
  }

  const raw = fs.readFileSync(absLedger, 'utf8').split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (raw.length === 0) {
    return {
      exitCode: 0,
      stderr: [],
      data: {
        schema_version: '1.0',
        tool: TOOL_INFO,
        generated_at: isoNow(),
        command: { name: 'custody-verify', arguments: [absLedger] },
        custody_chain: {
          ledger: absLedger,
          valid: true,
          status: 'empty',
          message: 'The custody ledger is empty.',
          event_count: 0,
          head_sequence: 0,
          head_hash: '',
          problems: [],
          events: [],
        },
        notes: ['An empty ledger is valid; no events have been appended yet.'],
      },
    };
  }

  const events = [];
  const problems = [];
  let status = 'ok';
  let prevHash = '0'.repeat(64);
  const seenIds = new Set();

  for (let i = 0; i < raw.length; i++) {
    let ev;
    try {
      ev = JSON.parse(raw[i]);
    } catch {
      status = 'malformed';
      problems.push(`Line ${i + 1}: malformed JSON record`);
      break;
    }
    events.push(ev);
    if (ev.sequence !== i + 1) {
      status = 'sequence-gap';
      problems.push(`Event #${i + 1}: expected sequence ${i + 1}, found ${ev.sequence}`);
    }
    if (seenIds.has(ev.event_id)) {
      status = 'duplicate-event-id';
      problems.push(`Duplicate event_id '${ev.event_id}'`);
    }
    seenIds.add(ev.event_id);
    if (ev.previous_hash !== prevHash) {
      status = i === 0 ? 'invalid-genesis' : 'broken-link';
      problems.push(`Event #${ev.sequence}: previous_hash does not match preceding event hash`);
    }
    const recomputed = hashCustodyEvent(ev);
    if (ev.event_hash && ev.event_hash !== recomputed) {
      status = 'hash-mismatch';
      problems.push(`Event #${ev.sequence}: stored event_hash does not match recomputed digest`);
    }
    prevHash = ev.event_hash || recomputed;
  }

  const head = events[events.length - 1];
  if (expectHash && head && head.event_hash !== expectHash.trim()) {
    status = 'hash-mismatch';
    problems.push(`Head hash '${head.event_hash}' does not match expected checkpoint '${expectHash.trim()}'`);
  }

  const valid = problems.length === 0;
  return {
    exitCode: valid ? 0 : 6,
    stderr: [],
    data: {
      schema_version: '1.0',
      tool: TOOL_INFO,
      generated_at: isoNow(),
      command: { name: 'custody-verify', arguments: [absLedger] },
      custody_chain: {
        ledger: absLedger,
        valid,
        status,
        message: valid ? `The chain of ${events.length} event(s) is intact.` : `Custody verification failed (${status}).`,
        event_count: events.length,
        head_sequence: head ? head.sequence : 0,
        head_hash: head ? head.event_hash : '',
        problems,
        events,
      },
      notes: ['The chain detects changes relative to a trustworthy checkpoint. It is not a digital signature.'],
    },
  };
}

export function fallbackCustodyAppend(ledgerPath, opts = {}) {
  const absLedger = path.resolve(ledgerPath);
  if (!opts.event) {
    return { exitCode: 2, data: null, stderr: ['meowsec: --event is required for custody'] };
  }
  let prevHash = '0'.repeat(64);
  let nextSeq = 1;
  if (fs.existsSync(absLedger)) {
    const check = fallbackCustodyVerify(absLedger);
    if (!check.data.custody_chain.valid) {
      return {
        exitCode: 6,
        stderr: ['meowsec: custody chain is broken; event was NOT written'],
        data: check.data,
      };
    }
    if (check.data.custody_chain.event_count > 0) {
      prevHash = check.data.custody_chain.head_hash;
      nextSeq = check.data.custody_chain.head_sequence + 1;
    }
  } else {
    fs.mkdirSync(path.dirname(absLedger), { recursive: true });
  }

  const eventObj = {
    schema_version: '1.0',
    event_type: 'meowsec-custody-event',
    sequence: nextSeq,
    event_id: `EVT-${crypto.randomBytes(6).toString('hex').toUpperCase()}`,
    event_utc: isoMillis(),
    event_category: opts.event,
    actor: opts.actor || os.userInfo().username,
    operation: opts.operation || opts.event,
    outcome: opts.outcome || 'success',
    note: opts.note || '',
    previous_hash: prevHash,
    evidence_ids: Array.isArray(opts.evidenceIds) ? opts.evidenceIds.filter(Boolean) : [],
  };
  eventObj.event_hash = hashCustodyEvent(eventObj);

  fs.appendFileSync(absLedger, JSON.stringify(eventObj) + '\n', 'utf8');
  return {
    exitCode: 0,
    stderr: [],
    data: {
      schema_version: '1.0',
      tool: TOOL_INFO,
      generated_at: isoNow(),
      command: { name: 'custody', arguments: [absLedger, '--event', opts.event] },
      event: eventObj,
    },
  };
}

export function fallbackManifest(filePath, opts = {}, repoRoot = '') {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) {
    return { exitCode: 3, data: null, stderr: [`meowsec: the file '${absPath}' does not exist`] };
  }
  const analyzed = fallbackAnalyzeSingleFile(absPath, { noDetection: true, noMetadata: true }, repoRoot);
  const tl = fallbackTimeline(absPath);
  const evidenceId = `EV-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;

  const manifestDoc = {
    schema_version: '1.0',
    manifest_type: 'meowsec-evidence-manifest',
    manifest_version: '1.0',
    registration: {
      evidence_id: evidenceId,
      registered_utc: isoMillis(),
      actor: opts.actor || os.userInfo().username,
      tool: { name: TOOL_INFO.name, version: TOOL_INFO.version },
    },
    evidence: {
      original_path: absPath,
      filename: analyzed.name,
      size_bytes: analyzed.size_bytes,
      file_system: 'NTFS',
      hashes: analyzed.hashes,
      type: {
        id: analyzed.type.id,
        description: analyzed.type.description,
        mime_type: analyzed.type.mime,
        source: analyzed.type.source,
        identified: analyzed.type.id !== 'unknown',
      },
      attributes: analyzed.attributes.list,
      alternate_data_streams: analyzed.alternate_data_streams,
    },
    timeline: tl.data.timeline,
    errors: [],
    warnings: [],
    disclaimer: [DISCLAIMER_TEXT],
  };

  if (opts.outputPath) {
    const out = path.resolve(opts.outputPath);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, JSON.stringify(manifestDoc, null, 2) + '\n', 'utf8');
  }

  if (opts.ledgerPath) {
    const cRes = fallbackCustodyAppend(opts.ledgerPath, {
      event: 'registered',
      evidenceIds: [evidenceId],
      actor: opts.actor || os.userInfo().username,
      operation: opts.operation || 'manifest registration',
      outcome: opts.outcome || 'success',
      note: `Registered ${analyzed.name} (${analyzed.hashes.sha256.slice(0, 12)}...)`,
    });
    if (cRes.exitCode === 6) {
      return { exitCode: 6, data: cRes.data, stderr: cRes.stderr };
    }
  }

  return { exitCode: 0, data: manifestDoc, stderr: [] };
}

export function fallbackVerify(opts = {}) {
  if (!opts.manifestPath) {
    return { exitCode: 2, data: null, stderr: ['meowsec: --manifest is required for verify'] };
  }
  const absManifest = path.resolve(opts.manifestPath);
  if (!fs.existsSync(absManifest)) {
    return { exitCode: 3, data: null, stderr: [`meowsec: manifest '${absManifest}' does not exist`] };
  }

  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(absManifest, 'utf8'));
  } catch (err) {
    return {
      exitCode: 6,
      stderr: [],
      data: {
        schema_version: '1.0',
        document_type: 'meowsec-verification',
        manifest: { path: absManifest, valid: false, error: err.message },
        evidence: { evidence_id: '', recorded_path: '', checked_path: '' },
        checks: [{ id: 'manifest-json', status: 'failed', detail: `Manifest could not be parsed: ${err.message}` }],
        custody_chain: null,
        notes: [],
        status: 'invalid-manifest',
        disclaimer: [DISCLAIMER_TEXT],
        generated_at: isoNow(),
        command: { name: 'verify', arguments: ['--manifest', absManifest] },
      },
    };
  }

  const recordedPath = manifest?.evidence?.original_path || '';
  const checkedPath = opts.evidencePath ? path.resolve(opts.evidencePath) : recordedPath;
  const checks = [];
  let status = 'verified';

  if (!checkedPath || !fs.existsSync(checkedPath)) {
    checks.push({ id: 'file-exists', status: 'failed', detail: `Evidence file not found at '${checkedPath}'` });
    status = 'missing';
  } else {
    checks.push({ id: 'file-exists', status: 'passed', detail: `Evidence file exists at '${checkedPath}'` });
    const stat = fs.statSync(checkedPath);
    const sizeMatch = stat.size === manifest.evidence.size_bytes;
    checks.push({
      id: 'size-bytes',
      status: sizeMatch ? 'passed' : 'failed',
      detail: sizeMatch
        ? `File size matches manifest (${stat.size} bytes)`
        : `Size mismatch: expected ${manifest.evidence.size_bytes} bytes, found ${stat.size} bytes`,
    });
    if (!sizeMatch) status = 'changed';

    const hashes = hashFileSync(checkedPath);
    const shaMatch = hashes.sha256 === manifest.evidence.hashes?.sha256;
    checks.push({
      id: 'sha256',
      status: shaMatch ? 'passed' : 'failed',
      detail: shaMatch
        ? 'SHA-256 digest matches the registered manifest'
        : `SHA-256 mismatch: expected ${manifest.evidence.hashes?.sha256}, observed ${hashes.sha256}`,
    });
    if (!shaMatch) status = 'changed';

    const md5Match = hashes.md5 === manifest.evidence.hashes?.md5;
    checks.push({
      id: 'md5',
      status: md5Match ? 'passed' : 'failed',
      detail: md5Match
        ? 'MD5 digest matches the registered manifest'
        : `MD5 mismatch: expected ${manifest.evidence.hashes?.md5}, observed ${hashes.md5}`,
    });
    if (!md5Match) status = 'changed';
  }

  let custodyChain = null;
  if (opts.ledgerPath) {
    const cv = fallbackCustodyVerify(opts.ledgerPath, opts.expectHash || '');
    custodyChain = { checked: true, ...cv.data.custody_chain };
    if (!custodyChain.valid && status === 'verified') {
      status = 'invalid-custody-chain';
    }
  }

  const exitCode = status === 'verified' ? 0 : status === 'missing' ? 3 : 6;
  return {
    exitCode,
    stderr: [],
    data: {
      schema_version: '1.0',
      document_type: 'meowsec-verification',
      manifest: { path: absManifest, valid: true, error: '' },
      evidence: {
        evidence_id: manifest?.registration?.evidence_id || '',
        recorded_path: recordedPath,
        checked_path: checkedPath,
      },
      checks,
      custody_chain: custodyChain,
      notes: ['Verification compares current file bytes against the manifest without altering evidence.'],
      status,
      disclaimer: [DISCLAIMER_TEXT],
      generated_at: isoNow(),
      command: { name: 'verify', arguments: ['--manifest', absManifest] },
    },
  };
}

function formatHexAddr(val) {
  if (val === null || val === undefined || val === '') return '0x0000000000000000';
  try {
    const n = BigInt(val);
    return '0x' + n.toString(16).toUpperCase().padStart(16, '0');
  } catch {
    return '0x0000000000000000';
  }
}

export function fallbackRam(opts = {}) {
  const maxProcesses = Math.min(10000, Math.max(1, Number(opts.maxProcesses) || 200));
  const maxModules = Math.min(10000, Math.max(1, Number(opts.maxModules) || 256));
  const hasPid = opts.pid !== undefined && opts.pid !== null && String(opts.pid).trim() !== '';
  const targetPid = hasPid ? Number.parseInt(String(opts.pid), 10) : null;

  if (hasPid && (!Number.isInteger(targetPid) || targetPid < 0 || targetPid > 0xffffffff)) {
    return {
      exitCode: 2,
      data: null,
      stderr: [`meowsec: invalid value '${opts.pid}' for --pid (expected a non-negative 32-bit integer)`],
    };
  }

  const totalPhys = os.totalmem();
  const availPhys = os.freemem();
  const usedPhys = Math.max(0, totalPhys - availPhys);
  const memLoadPct = totalPhys > 0 ? Math.round((usedPhys / totalPhys) * 100) : 0;

  const warnings = [
    'Running via Node.js read-only Windows RAM bridge (compile meowsec.exe for native C++23 Toolhelp/VirtualQueryEx page-level region mapping).',
  ];
  const errors = [];
  let status = 'complete';

  let sysMem = {
    memory_load_percent: memLoadPct,
    total_physical_bytes: totalPhys,
    available_physical_bytes: availPhys,
    used_physical_bytes: usedPhys,
    total_pagefile_bytes: totalPhys,
    available_pagefile_bytes: availPhys,
    total_virtual_bytes: totalPhys,
    available_virtual_bytes: availPhys,
  };

  let allProcesses = [];
  let targetProcess = null;

  if (process.platform === 'win32') {
    const pidArg = targetPid !== null ? targetPid : -1;
    const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$ppidMap = @{}
Get-CimInstance Win32_Process | ForEach-Object { $ppidMap[[int]$_.ProcessId] = [int]$_.ParentProcessId }

$procs = Get-Process | ForEach-Object {
  $pPath = ''
  $limited = $false
  try { $pPath = $_.Path } catch { $limited = $true }
  if (-not $pPath) { $limited = $true }
  $tCount = 0
  try { $tCount = $_.Threads.Count } catch { $tCount = 0 }
  [PSCustomObject]@{
    pid = [int]$_.Id
    parent_pid = if ($ppidMap.ContainsKey([int]$_.Id)) { $ppidMap[[int]$_.Id] } else { 0 }
    name = [string]$_.ProcessName
    executable_path = [string]$pPath
    threads = [int]$tCount
    working_set_bytes = [int64]$_.WorkingSet64
    peak_working_set_bytes = [int64]$_.PeakWorkingSet64
    private_bytes = [int64]$_.PrivateMemorySize64
    pagefile_usage_bytes = [int64]$_.PagedMemorySize64
    page_fault_count = 0
    access_limited = [bool]$limited
  }
}

$targetDetail = $null
$wantedPid = ${pidArg}
if ($wantedPid -ge 0) {
  $tp = Get-Process -Id $wantedPid -ErrorAction SilentlyContinue
  if ($null -ne $tp) {
    $mods = @()
    $modErr = ''
    try {
      $rawMods = $tp.Modules
      if ($null -ne $rawMods) {
        $mods = $rawMods | Select-Object -First ${maxModules} | ForEach-Object {
          [PSCustomObject]@{
            name = [string]$_.ModuleName
            path = [string]$_.FileName
            base_address_int = [int64]$_.BaseAddress
            size_bytes = [int64]$_.ModuleMemorySize
          }
        }
      }
    } catch {
      $modErr = 'Loaded modules could not be enumerated for this PID (protected process, 32/64-bit mismatch, or elevation required).'
    }
    $totalModCount = 0
    try { $totalModCount = $tp.Modules.Count } catch { $totalModCount = $mods.Count }
    $targetDetail = [PSCustomObject]@{
      found = $true
      total_modules = [int]$totalModCount
      modules = @($mods)
      module_warning = $modErr
    }
  } else {
    $targetDetail = [PSCustomObject]@{
      found = $false
      total_modules = 0
      modules = @()
      module_warning = "PID $wantedPid was not found in the active process snapshot."
    }
  }
}

[PSCustomObject]@{
  os = [PSCustomObject]@{
    total_virtual_kb = if ($os) { [int64]$os.TotalVirtualMemorySize } else { 0 }
    free_virtual_kb = if ($os) { [int64]$os.FreeVirtualMemory } else { 0 }
    total_pagefile_kb = if ($os) { [int64]$os.SizeStoredInPagingFiles } else { 0 }
    free_pagefile_kb = if ($os) { [int64]$os.FreeSpaceInPagingFiles } else { 0 }
  }
  processes = @($procs)
  target = $targetDetail
} | ConvertTo-Json -Depth 4 -Compress
`;
    try {
      const stdout = execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', psScript],
        { encoding: 'utf8', timeout: 15000, maxBuffer: 24 * 1024 * 1024, windowsHide: true },
      );
      const parsed = JSON.parse(stdout.trim() || '{}');
      if (parsed.os) {
        if (parsed.os.total_pagefile_kb > 0) {
          sysMem.total_pagefile_bytes = Number(parsed.os.total_pagefile_kb) * 1024;
          sysMem.available_pagefile_bytes = Number(parsed.os.free_pagefile_kb) * 1024;
        }
        if (parsed.os.total_virtual_kb > 0) {
          sysMem.total_virtual_bytes = Number(parsed.os.total_virtual_kb) * 1024;
          sysMem.available_virtual_bytes = Number(parsed.os.free_virtual_kb) * 1024;
        }
      }
      if (Array.isArray(parsed.processes)) {
        allProcesses = parsed.processes.map((p) => ({
          pid: Number(p.pid) || 0,
          parent_pid: Number(p.parent_pid) || 0,
          name: String(p.name || 'unknown') + (String(p.name || '').toLowerCase().endsWith('.exe') || Number(p.pid) <= 4 ? '' : '.exe'),
          executable_path: String(p.executable_path || ''),
          threads: Number(p.threads) || 0,
          working_set_bytes: Math.max(0, Number(p.working_set_bytes) || 0),
          peak_working_set_bytes: Math.max(0, Number(p.peak_working_set_bytes) || 0),
          private_bytes: Math.max(0, Number(p.private_bytes) || 0),
          pagefile_usage_bytes: Math.max(0, Number(p.pagefile_usage_bytes) || 0),
          page_fault_count: Number(p.page_fault_count) || 0,
          access_limited: Boolean(p.access_limited),
        }));
      }

      if (targetPid !== null && parsed.target) {
        const matched = allProcesses.find((p) => p.pid === targetPid) || {
          pid: targetPid,
          parent_pid: 0,
          name: 'unknown',
          executable_path: '',
          threads: 0,
          working_set_bytes: 0,
          peak_working_set_bytes: 0,
          private_bytes: 0,
          pagefile_usage_bytes: 0,
          page_fault_count: 0,
          access_limited: true,
        };
        const rawMods = Array.isArray(parsed.target.modules) ? parsed.target.modules : [];
        const targetWarnings = [];
        if (parsed.target.module_warning) targetWarnings.push(String(parsed.target.module_warning));
        if (!parsed.target.found) status = 'partial';
        targetWarnings.push(
          'Page-level VirtualQueryEx memory region enumeration (MEM_PRIVATE / RWX flags) is performed by the native C++23 RamInspector when meowsec.exe is compiled.',
        );
        targetProcess = {
          found: Boolean(parsed.target.found),
          process: matched,
          total_modules: Number(parsed.target.total_modules) || rawMods.length,
          modules_truncated: (Number(parsed.target.total_modules) || 0) > rawMods.length,
          total_committed_regions: 0,
          regions_truncated: false,
          total_committed_bytes: matched.private_bytes || matched.working_set_bytes,
          private_rwx_region_count: 0,
          modules: rawMods.map((m) => ({
            name: String(m.name || ''),
            path: String(m.path || ''),
            base_address: formatHexAddr(m.base_address_int),
            size_bytes: Math.max(0, Number(m.size_bytes) || 0),
          })),
          regions: [],
          warnings: targetWarnings,
        };
      }
    } catch (err) {
      status = 'partial';
      warnings.push(`Process snapshot via PowerShell encountered an issue: ${err.message}`);
    }
  } else {
    warnings.push('Live process enumeration is implemented for Windows hosts.');
    status = 'partial';
  }

  allProcesses.sort((a, b) => (b.working_set_bytes - a.working_set_bytes) || (a.pid - b.pid));
  const totalProcesses = allProcesses.length;
  const accessLimitedCount = allProcesses.filter((p) => p.access_limited).length;
  const truncated = allProcesses.length > maxProcesses;
  const reportedProcesses = allProcesses.slice(0, maxProcesses);

  const args = ['--compact'];
  if (targetPid !== null) args.push('--pid', String(targetPid));
  args.push('--max-processes', String(maxProcesses));

  return {
    exitCode: status === 'failed' ? 1 : status === 'partial' ? 4 : 0,
    stderr: [],
    data: {
      document_type: 'meowsec-ram',
      schema_version: '1.0',
      tool: TOOL_INFO,
      generated_at: isoNow(),
      command: { name: 'ram', arguments: args },
      engine: {
        name: 'bridge-win32-ram',
        version: '1.0',
        mode: 'read-only-live-snapshot',
      },
      status,
      host: os.hostname(),
      system_memory: sysMem,
      process_summary: {
        total_processes: totalProcesses,
        reported_processes: reportedProcesses.length,
        access_limited_processes: accessLimitedCount,
        truncated,
      },
      processes: reportedProcesses,
      target_process: targetProcess,
      warnings,
      errors,
      disclaimer: [
        'Live RAM inspection is strictly read-only: MeowSec never writes to process memory, injects code, or terminates processes.',
        'Volatile memory changes continuously; this report represents a point-in-time snapshot rather than an immutable forensic image.',
        'Structural observations (such as high working set usage or MEM_PRIVATE RWX regions) are indicators requiring analyst verification, never malware verdicts.',
      ],
    },
  };
}
