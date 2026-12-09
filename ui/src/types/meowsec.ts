export type EngineMode = 'native' | 'fallback' | 'sample-report';

export interface EngineStatus {
  mode: 'native' | 'fallback';
  exePath: string | null;
  repoRoot: string;
  customExe: string;
  caseDir: string;
  presets: {
    demoEvidenceDir: string | null;
    legacyEvidenceDir: string | null;
    sampleAnalyzeReport: string | null;
    sampleBatchReport: string | null;
  };
}

export interface CommandResponse<T = unknown> {
  exitCode: number;
  outcome: string;
  hasReport: boolean;
  data: T | null;
  stderr: string[];
  error?: string | null;
  durationMs: number;
  commandLine: string;
  args?: string[];
  mode: EngineMode;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Verdict = 'not-suspicious' | 'suspicious' | 'highly-suspicious' | 'none';

export interface DependencyInfo {
  name: string;
  available: boolean;
  path: string;
  version: string;
  purpose: string;
  message: string;
}

export interface Finding {
  rule_id: string;
  rule_name: string;
  severity: Severity;
  category: string;
  description: string;
  evidence: string;
  rationale: string;
  source: string;
  offset?: number;
}

export interface ArchiveEntry {
  path: string;
  size_bytes: number | null;
  file_type: string;
  mode: number | null;
  modified_utc: string | null;
  encrypted: boolean;
  flags: {
    traversal_path: boolean;
    absolute_path: boolean;
    hidden_name: boolean;
    unusual_path: boolean;
    name_sanitized: boolean;
  };
  unusual_reasons: string[];
}

export interface FormatExtraction {
  status: string;
  engine: 'libarchive' | 'qpdf' | 'mediainfo' | string;
  engine_version: string | null;
  result: Record<string, unknown> | null;
  errors: string[];
  notes: string[];
}

export interface FileResult {
  path: string;
  name: string;
  extension: string;
  size_bytes: number;
  timestamps: {
    created_utc: string;
    modified_utc: string;
    accessed_utc: string;
    available?: boolean;
  };
  attributes: {
    hidden: boolean;
    read_only: boolean;
    system: boolean;
    archive: boolean;
    encrypted: boolean;
    compressed: boolean;
    reparse_point: boolean;
    offline: boolean;
    sparse: boolean;
    executable_extension: boolean;
    directory: boolean;
    list: string[];
  };
  owner: string;
  alternate_data_streams: string[];
  type: {
    id: string;
    description: string;
    mime: string;
    source: string;
    confidence: string;
    magic_offset?: number;
    magic_hex: string;
  };
  extension_mismatch: {
    mismatched: boolean;
    declared_extension: string;
    declared_type: string;
    detected_type_id: string;
    detected_type: string;
    explanation: string;
  };
  hashes: {
    sha256: string;
    md5: string;
    computed: boolean;
  };
  metadata: {
    provider: string;
    extracted: boolean;
    fields: Record<string, string>;
    notes: string[];
  };
  format_extraction?: FormatExtraction;
  findings: Finding[];
  verdict: Verdict;
  status: 'ok' | 'partial' | 'failed';
  status_message: string;
  duration_ms: number;
}

export interface DuplicateGroup {
  sha256: string;
  size_bytes: number;
  redundant_bytes: number;
  files: string[];
}

export interface AnalysisSummary {
  files_analyzed: number;
  files_failed: number;
  files_partial: number;
  total_bytes: number;
  findings_total: number;
  findings_by_severity: Record<Severity, number>;
  suspicious_files: number;
  verdict: Verdict;
  duplicates: {
    groups: number;
    duplicate_files: number;
    redundant_bytes: number;
  };
}

export interface AnalysisReport {
  schema_version: string;
  tool: { name: string; version: string; tagline?: string };
  generated_at: string;
  command: { name: string; arguments: string[] };
  target: { path: string; type: 'file' | 'directory' };
  dependencies: DependencyInfo[];
  warnings: string[];
  errors: string[];
  results: FileResult[];
  summary: AnalysisSummary;
  duplicate_groups?: DuplicateGroup[];
  directories_visited?: number;
  truncated?: boolean;
  disclaimer?: { statement: string };
}

export interface StringsReport {
  document_type: 'meowsec-strings';
  schema_version: string;
  generated_at: string;
  target: { path: string; size_bytes: number; sha256: string };
  options: { min_length: number; max_strings: number; max_string_bytes: number; max_file_bytes: number };
  engine: { name: string; version: string };
  status: string;
  strings: Array<{
    offset: number;
    byte_length: number;
    char_length: number;
    encoding: 'ascii' | 'utf-8' | 'utf-16le' | 'utf-16be';
    text: string;
    truncated: boolean;
  }>;
  encoding_counts: Record<string, number>;
  truncated: boolean;
  summary: {
    total_strings: number;
    truncated_strings: number;
    skipped_candidates: number;
    bytes_scanned: number;
    output_bytes: number;
  };
  warnings: string[];
  errors: string[];
  disclaimer?: { statement: string };
}

export interface EntropyReport {
  document_type: 'meowsec-entropy';
  schema_version: string;
  generated_at: string;
  target: { path: string; size_bytes: number; sha256: string };
  options: { block_size: number; max_blocks: number; max_file_bytes: number };
  engine: { name: string; version: string };
  status: string;
  whole_file: { entropy: number; size_bytes: number };
  blocks: Array<{ offset: number; size_bytes: number; entropy: number }>;
  summary: {
    min: number;
    max: number;
    mean: number;
    stddev: number;
    histogram: Array<{ lower_bound: number; upper_bound: number; count: number }>;
    total_blocks: number;
  };
  sampled: boolean;
  warnings: string[];
  errors: string[];
  disclaimer?: { statement: string };
}

export interface PeReport {
  document_type: 'meowsec-pe';
  schema_version: string;
  generated_at: string;
  target: { path: string; size_bytes: number; sha256: string };
  engine: { name: string; version: string };
  status: string;
  dos_header: { e_magic: string; e_lfanew: number } | null;
  coff_header: {
    machine: string;
    machine_name: string;
    number_of_sections: number;
    time_date_stamp: number;
    time_date_stamp_utc: string | null;
    characteristics: number;
    characteristics_flags: string[];
    size_of_optional_header: number;
  } | null;
  optional_header: {
    magic: string;
    format: string;
    linker_version: string;
    size_of_code: number;
    address_of_entry_point: number;
    image_base: number;
    image_base_hex: string;
    section_alignment: number;
    file_alignment: number;
    size_of_image: number;
    size_of_headers: number;
    checksum: number;
    subsystem: number;
    subsystem_name: string;
    dll_characteristics_flags: string[];
  } | null;
  entry_point: {
    rva: number;
    va: number;
    section: string | null;
    in_executable_section: boolean;
  } | null;
  sections: {
    count: number;
    total_count: number;
    truncated: boolean;
    entries: Array<{
      name: string;
      virtual_address: number;
      virtual_size: number;
      raw_offset: number;
      raw_size: number;
      characteristics: number;
      flags: string[];
      raw_range_within_file: boolean;
    }>;
  };
  data_directories: Array<{ index: number; name: string; virtual_address: number; size: number; mapped: boolean }>;
  security_directory: { present: boolean; file_offset: number | null; size: number | null; within_file: boolean | null };
  tls_directory: { present: boolean; callback_count: number; callbacks_truncated: boolean; callbacks: number[] };
  imports: {
    dll_count: number;
    function_count: number;
    total_function_count: number;
    truncated: boolean;
    dlls: Array<{ name: string; functions: Array<{ name: string; by_ordinal: boolean; ordinal: number | null; iat_rva: number }> }>;
  };
  exports: { count: number; total_count: number; truncated: boolean; module_name: string | null; entries: Array<Record<string, unknown>> };
  resources: { count: number; total_count: number; truncated: boolean; entries: Array<Record<string, unknown>> };
  debug_directory: Array<Record<string, unknown>>;
  rich_header: { present: boolean; valid: boolean | null; entries: Array<Record<string, unknown>> };
  anomalies: Array<{ code: string; message: string }>;
  warnings: string[];
  errors: string[];
  disclaimer?: { statement: string };
}

export interface CarveCandidate {
  id: string;
  format: string;
  extension: string;
  offset: number;
  size_bytes: number;
  end_marker_found: boolean;
  end_marker: string | null;
  validation_status: 'valid' | 'incomplete' | 'malformed' | 'size-limit-exceeded';
  validation_reason: string;
  overlaps_earlier: boolean;
  overlapping_candidate_id: string | null;
  limitations: string[];
}

export interface CarveExport {
  id: string;
  status: string;
  output_path: string | null;
  sha256: string | null;
  bytes_written: number;
  error?: string;
}

export interface CarveReport {
  document_type: 'meowsec-carving';
  schema_version: string;
  generated_at: string;
  target: { path: string; size_bytes: number; sha256: string };
  options: {
    formats: string[];
    max_candidates: number;
    export_requested: boolean;
    export_all: boolean;
    output_dir: string | null;
  };
  engine: { name: string; version: string };
  status: string;
  summary: {
    bytes_scanned: number;
    candidates_total: number;
    candidates_valid: number;
    candidates_incomplete: number;
    candidates_malformed: number;
    candidates_overlapping: number;
    by_format: Record<string, number>;
    exports_attempted: number;
    exports_succeeded: number;
    exports_skipped: number;
    exports_failed: number;
    exported_bytes: number;
  };
  candidates: CarveCandidate[];
  exports: CarveExport[];
  limitations: string[];
  warnings: string[];
  errors: string[];
  disclaimer?: { statement: string };
}

export interface TimelineEntry {
  kind: 'mtime' | 'atime' | 'ctime' | 'btime';
  label: string;
  available: boolean;
  utc: string | null;
  local_time: string | null;
  utc_offset: string;
  timezone: string;
  source: string;
  semantics: string;
  confidence: 'high' | 'medium' | 'low' | 'none';
  note: string;
}

export interface TimelineReport {
  schema_version: string;
  generated_at: string;
  target?: { path: string };
  timeline: {
    file_system: string;
    timestamps_are_utc: boolean;
    entries: TimelineEntry[];
    notes: string[];
  };
  disclaimer?: string[];
}

export interface ManifestReport {
  schema_version: string;
  manifest_type: string;
  manifest_version: string;
  registration: {
    evidence_id: string;
    registered_utc: string;
    actor: string;
    tool: { name: string; version: string };
  };
  evidence: {
    original_path: string;
    filename: string;
    size_bytes: number;
    file_system: string;
    hashes: { sha256: string; md5: string; computed: boolean };
    type: { id: string; description: string; mime_type: string; source: string; identified: boolean };
    attributes: string[];
    alternate_data_streams: string[];
  };
  timeline: TimelineReport['timeline'];
  errors: string[];
  warnings: string[];
  disclaimer?: string[];
}

export interface CustodyEvent {
  sequence: number;
  event_id: string;
  event_utc: string;
  event_category: string;
  actor: string;
  operation: string;
  outcome: string;
  note: string;
  previous_hash: string;
  event_hash: string;
  evidence_ids: string[];
}

export interface CustodyVerifyReport {
  schema_version: string;
  generated_at: string;
  custody_chain: {
    ledger: string;
    valid: boolean;
    status: string;
    message: string;
    event_count: number;
    head_sequence: number;
    head_hash: string;
    problems: string[];
    events?: CustodyEvent[];
  };
  notes: string[];
}

export interface VerifyReport {
  schema_version: string;
  document_type: 'meowsec-verification';
  generated_at: string;
  manifest: { path: string; valid: boolean; error: string };
  evidence: { evidence_id: string; recorded_path: string; checked_path: string };
  checks: Array<{ id: string; status: 'passed' | 'failed' | 'skipped' | 'warning'; detail: string }>;
  custody_chain: (CustodyVerifyReport['custody_chain'] & { checked?: boolean }) | null;
  notes: string[];
  status: string;
  disclaimer?: string[];
}

export interface HistoryEntry {
  id: number;
  timestamp_utc: string;
  command: string;
  target: string;
  sha256: string;
  files_analyzed: number;
  findings: number;
  verdict: Verdict;
  report_path: string;
}

export interface HistoryReport {
  schema_version: string;
  generated_at: string;
  database_path: string;
  available: boolean;
  sqlite_version: string;
  recovered: boolean;
  damaged_database_backup: string;
  entries: HistoryEntry[];
  entry_count: number;
  warnings: string[];
  errors: string[];
}

export interface DepsReport {
  schema_version: string;
  generated_at: string;
  dependencies: DependencyInfo[];
  warnings: string[];
}

export interface VersionReport {
  schema_version: string;
  generated_at: string;
  tool: { name: string; version: string; tagline: string; description: string; compiler: string };
  features: string[];
}

export interface DriveInfo {
  letter: string;
  name: string;
  path: string;
  totalBytes: number | null;
  freeBytes: number | null;
}

export interface BrowseResponse {
  dir: string;
  parent: string | null;
  isDrivesView?: boolean;
  drives?: DriveInfo[];
  items: Array<{
    name: string;
    path: string;
    isDirectory: boolean;
    isDrive?: boolean;
    size: number;
    freeBytes?: number | null;
    totalBytes?: number | null;
  }>;
}

export interface RamProcess {
  pid: number;
  parent_pid: number;
  name: string;
  executable_path: string;
  threads: number;
  working_set_bytes: number;
  peak_working_set_bytes: number;
  private_bytes: number;
  pagefile_usage_bytes: number;
  page_fault_count: number;
  access_limited: boolean;
}

export interface RamModule {
  name: string;
  path: string;
  base_address: string;
  size_bytes: number;
}

export interface RamRegion {
  base_address: string;
  allocation_base: string;
  size_bytes: number;
  state: string;
  type: string;
  protect: string;
  executable: boolean;
  writable: boolean;
  private_rwx: boolean;
}

export interface RamProcessDetail {
  found: boolean;
  process: RamProcess;
  total_modules: number;
  modules_truncated: boolean;
  total_committed_regions: number;
  regions_truncated: boolean;
  total_committed_bytes: number;
  private_rwx_region_count: number;
  modules: RamModule[];
  regions: RamRegion[];
  warnings: string[];
}

export interface RamReport {
  document_type: 'meowsec-ram';
  schema_version: string;
  generated_at: string;
  engine: { name: string; version: string; mode: string };
  status: string;
  host: string;
  system_memory: {
    memory_load_percent: number;
    total_physical_bytes: number;
    available_physical_bytes: number;
    used_physical_bytes: number;
    total_pagefile_bytes: number;
    available_pagefile_bytes: number;
    total_virtual_bytes: number;
    available_virtual_bytes: number;
  };
  process_summary: {
    total_processes: number;
    reported_processes: number;
    access_limited_processes: number;
    truncated: boolean;
  };
  processes: RamProcess[];
  target_process: RamProcessDetail | null;
  warnings: string[];
  errors: string[];
  disclaimer?: string[];
}

export type ActiveView =
  | 'dashboard'
  | 'analyze'
  | 'batch'
  | 'deepdives'
  | 'ram'
  | 'integrity'
  | 'history'
  | 'engines';

export type DeepDiveTab = 'strings' | 'entropy' | 'pe' | 'carve';
export type IntegrityTab = 'manifest' | 'verify' | 'custody' | 'timeline';
