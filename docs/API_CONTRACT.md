# API CONTRACT

This document is the contract between `meowsec.exe` and any consumer (the Qt
6 front end, a script, another tool). It describes the command syntax, the
JSON documents, the exit codes and the error semantics.

The contract version of the analysis report (`analyze` and `batch`) is
`schema_version = "1.1"`. The other documents of the command line interface
(`version`, `history`, `deps`) and the documents of phase M7 (`manifest`,
`custody`, `custody-verify`, `verify`, `timeline`) keep their own version
`1.0`.

The version 1.1 differs from the version 1.0 only by one additional key,
`format_extraction`, in the entry of a file. A consumer that does not know
the key ignores it: the report of the version 1.1 is a valid report of the
version 1.0 with one more key. No field was renamed, removed or retyped.

The JSON implementation behind the reports changed in phase M2 (nlohmann/json
instead of the own implementation). The **format did not change**: the key
names, the values, the order of the keys and the formatting of the documents
are identical, the golden report file is byte identical.

---

## 1. Command syntax

```
meowsec.exe <command> [options]
```

| Command | Argument | Output |
| --- | --- | --- |
| `analyze <file>` | path of a single file | one JSON report on stdout |
| `batch <folder>` | path of a directory | one JSON report on stdout |
| `history` | - | one JSON report on stdout |
| `deps` | - | one JSON report on stdout |
| `version` | - | one JSON report on stdout |
| `manifest <file>` | path of a single file | the evidence manifest on stdout (phase M7) |
| `custody <ledger>` | path of the custody ledger | the appended event on stdout (phase M7) |
| `custody-verify <ledger>` | path of the custody ledger | the state of the chain on stdout (phase M7) |
| `verify --manifest <file>` | - | the verification result on stdout (phase M7) |
| `timeline <file>` | path of a single file | the MACB timeline on stdout (phase M7) |
| `strings <file>` | path of a single file | the document `meowsec-strings` on stdout (phase M11) |
| `entropy <file>` | path of a single file | the document `meowsec-entropy` on stdout (phase M11) |
| `pe <file>` | path of a single file | the document `meowsec-pe` on stdout (phase M12) |
| `carve <file>` | path of a single file | the document `meowsec-carving` on stdout (phase M15) |
| `--help`, `-h`, `help`, `/?` | - | plain text help on stdout |

### Options

| Option | Applies to | Meaning |
| --- | --- | --- |
| `-o`, `--output <file>` | all JSON commands | additionally writes the report to `<file>` (directories are created) |
| `--history-db <file>` | `history`, `analyze`, `batch` | uses a specific SQLite database instead of `%LOCALAPPDATA%\MeowSec\history.db` |
| `--max-files <n>` | `batch` | stops after `n` files; the report is marked `truncated` |
| `--limit <n>` | `history` | number of entries to return (default 20) |
| `--clear` | `history` | deletes all stored entries |
| `--recover` | `history` | moves a damaged history database aside (the file is kept) and creates a new one |
| `--no-recursive` | `batch` | does not descend into subdirectories |
| `--recursive` | `batch` | descends into subdirectories (default) |
| `--skip-hidden` | `batch` | skips files whose name starts with a dot |
| `--follow-symlinks` | `batch` | follows symbolic links (default: skipped and reported) |
| `--owner` | `analyze`, `batch` | resolves the owner account (slower) |
| `--no-hashes` | `analyze`, `batch` | skips the hashing step |
| `--no-metadata` | `analyze`, `batch` | skips the metadata extraction |
| `--no-detection` | `analyze`, `batch` | skips the detection rules |
| `--pretty` | all JSON commands | pretty printed JSON (default) |
| `--compact` | all JSON commands | single line JSON |
| `-q`, `--quiet` | `batch` | suppresses the progress messages on stderr |
| `--manifest <file>` | `verify` | the manifest of the evidence (phase M7) |
| `--ledger <file>` | `custody`, `custody-verify`, `verify`, `manifest` | the chain of custody (phase M7) |
| `--evidence <id>` | `custody` | the identifier of an evidence file; may be repeated (phase M7) |
| `--evidence <file>` | `verify` | the file to check; without it the path of the manifest is used (phase M7) |
| `--event <type>` | `custody` | the type of the event (phase M7) |
| `--actor <name>` | `custody`, `manifest` | the operator or the system that acts (phase M7) |
| `--operation <text>` | `custody` | what was done (phase M7) |
| `--outcome <text>` | `custody` | the result of the operation (phase M7) |
| `--note <text>` | `custody` | a free text note (phase M7) |
| `--expect-hash <hash>` | `custody-verify`, `verify` | the expected head of the chain, a checkpoint (phase M7) |

### Streams

* **stdout** carries the JSON document and nothing else. A consumer can parse
  stdout directly.
* **stderr** carries the progress messages (`meowsec: analysing ...`) and
  human readable errors.

## 2. Exit codes

| Code | Name | When it is returned |
| --- | --- | --- |
| 0 | `Success` | the command completed, nothing was skipped silently |
| 1 | `InternalError` | an unexpected internal failure |
| 2 | `UsageError` | unknown command, unknown option, missing argument, target is not a directory for `batch` |
| 3 | `TargetError` | the file/folder does not exist or cannot be read |
| 4 | `PartialSuccess` | the analysis ran but something was skipped or failed (see `errors` in the report); `verify` uses it for an **incomplete** verification; `carve` uses it when an existing destination file is protected (`already-exists`) or a per-candidate export fails |
| 5 | `OutputError` | the report file, output directory, or history database could not be written/opened |
| 6 | `VerificationFailed` | `verify`/`custody-verify` found a discrepancy: the evidence changed, the manifest is invalid or the chain is broken (phase M7) |

**Note (M0)**: the batch report used to list the scan failures in the
`warnings` array. Failures are now reported in `errors` and warnings remain
warnings. The schema version is unchanged, because the semantics of the two
arrays are now the ones the contract describes.

Exit code 4 is the *honest* result for an incomplete scan. It must not be
treated as a crash.

## 3. The analysis report

```jsonc
{
  "schema_version": "1.1",
  "tool": {
    "name": "MeowSec",
    "version": "0.1.0",
    "tagline": "Investigating suspicious files, one meow at a time."
  },
  "generated_at": "2026-11-22T09:32:26Z",     // ISO-8601, UTC
  "command": {
    "name": "analyze",                          // analyze | batch | history | deps | version
    "arguments": ["samples/evidence/photo.jpg"]
  },
  "target": {
    "path": "C:\\Evidence\\sample.pdf",         // absolute path
    "type": "file"                              // file | directory
  },
  "dependencies": [
    {
      "name": "exiftool",
      "available": false,
      "path": "",
      "version": "",
      "purpose": "Metadata extraction (EXIF, XMP, document properties)",
      "message": "ExifTool was not found in PATH. ..."
    }
    // nine entries: exiftool, exiv2, libmagic, yara, libarchive, pe-parse, qpdf, mediainfo, sqlite
  ],
  "warnings": [ "..." ],
  "errors":   [ "..." ],
  "results":  [ /* one object per analysed file */ ],
  "summary":  { /* see below */ },
  "duplicate_groups": [ /* only in batch reports */ ],
  "directories_visited": 3,                    // only in batch reports
  "truncated": false,                           // only in batch reports
  "disclaimer": {
    "statement": "Findings are indicators that require human verification. ..."
  }
}
```

### 3.1 `results[]` - one analysed file

| Field | Type | Description |
| --- | --- | --- |
| `path` | string | absolute path of the file |
| `name` | string | file name |
| `extension` | string | lower case extension without the dot ("" when there is none) |
| `size_bytes` | integer | size in bytes |
| `timestamps.created_utc` | string | ISO-8601 UTC |
| `timestamps.modified_utc` | string | ISO-8601 UTC |
| `timestamps.accessed_utc` | string | ISO-8601 UTC |
| `timestamps.available` | boolean | present only when the timestamps are unavailable |
| `attributes.hidden` | boolean | |
| `attributes.read_only` | boolean | |
| `attributes.system` | boolean | |
| `attributes.archive` | boolean | |
| `attributes.encrypted` | boolean | EFS |
| `attributes.compressed` | boolean | NTFS compression |
| `attributes.reparse_point` | boolean | symlink / junction |
| `attributes.offline` | boolean | |
| `attributes.sparse` | boolean | |
| `attributes.executable_extension` | boolean | the extension is in the executable list |
| `attributes.directory` | boolean | |
| `attributes.list` | string[] | the active attributes as names |
| `owner` | string | `DOMAIN\account`, empty when it could not be resolved |
| `alternate_data_streams` | string[] | names of the NTFS alternate data streams (for example `Zone.Identifier`), without the unnamed default stream |
| `type.id` | string | e.g. `pe`, `png`, `pdf`, `zip`, `text`, `unknown` |
| `type.description` | string | human readable type |
| `type.mime` | string | MIME type |
| `type.source` | string | `libmagic`, `magic`, `text-heuristic`, `none` |
| `type.confidence` | string | `high`, `medium`, `low`, `none` |
| `type.magic_offset` | integer | offset of the matching signature |
| `type.magic_hex` | string | the raw bytes at the offset |
| `extension_mismatch.mismatched` | boolean | `true` when the extension contradicts the content |
| `extension_mismatch.declared_extension` | string | |
| `extension_mismatch.declared_type` | string | what the extension suggests |
| `extension_mismatch.detected_type_id` | string | |
| `extension_mismatch.detected_type` | string | |
| `extension_mismatch.explanation` | string | why this is an indicator |
| `hashes.sha256` | string | 64 hex characters, "" when hashing was skipped |
| `hashes.md5` | string | 32 hex characters, "" when hashing was skipped |
| `hashes.computed` | boolean | |
| `metadata.provider` | string | `exiftool`, `exiv2`, `builtin` or `none` (deterministic precedence `ExifTool -> Exiv2 -> built-in`) |
| `metadata.extracted` | boolean | |
| `metadata.fields` | object | provider specific fields (ExifTool tags, normalized Exiv2 keys such as `Camera.Make`/`GPS.Latitude`, or `PE.*`/`Image.*`/`PDF.*` for the built-in reader) |
| `metadata.notes` | string[] | limitations of the provider |
| `format_extraction` | object | the result of the optional format inspection, see 3.2; the key is absent when no optional engine applies to the file |
| `findings[]` | array | the indicators, see 3.2 |
| `verdict` | string | `not-suspicious`, `suspicious`, `highly-suspicious`, `none` |
| `status` | string | `ok`, `partial`, `failed` |
| `status_message` | string | why the status is not `ok` |
| `duration_ms` | integer | analysis time of this file |

### 3.2 `format_extraction` (optional, schema 1.1)

The optional format inspection of an archive (`libarchive`), a PDF document
(`qpdf`), or an audio/video container (`mediainfo`, added in M14). The key is
present when an optional engine applies to the file and inspection was
requested. It is absent for every other format; an empty object is never
written.

| Field | Type | Description |
| --- | --- | --- |
| `status` | string | `ok`, `partial`, `unsupported`, `malformed`, `size-limit-exceeded`, `timeout`, `tool-unavailable`, `failed` |
| `engine` | string | `libarchive`, `qpdf`, or `mediainfo` |
| `engine_version` | string or null | the version of the engine, `null` when it is not known |
| `result` | object or null | the engine specific result, see below; `null` when the engine produced no result |
| `errors` | string[] | the errors of the engine, each as `code: message` |
| `notes` | string[] | informational context, never an error |

The **precedence** of the statuses, if several conditions apply at the same
time, is:

1. `size-limit-exceeded` – the file was rejected by the limit of the engine
   before the engine was used.
2. `tool-unavailable` – the engine could not be used at all (it is not
   linked into the build, its runtime library or the PDF helper is missing).
   It is only reported when no rule of a higher priority applies.
3. `timeout` – the engine was started but did not answer in time.
4. `failed` – the engine died, wrote something that is not a JSON document,
   wrote too much output or exited with an unexpected code.
5. `malformed`, `unsupported`, `partial` – the engine was used and the
   verdict belongs to the content of the file.
6. `ok` – the engine was used and the result is complete.

A parser or a helper failure is never reported as a successful extraction.

The result of the **archive engine** (`libarchive`) is the list of the
entries of the archive. Nothing is extracted and no entry is decompressed:

```jsonc
"result": {
  "archive_format": "ZIP 2.0 (deflation)",
  "compression_filter": "deflate",
  "entry_count": 2,                  // the number of the reported entries
  "reported_entry_count": 2,         // the number the archive states (optional)
  "entries_truncated": false,        // true when the archive has more than 1000 entries
  "entries": [
    {
      "path": "readme.txt",
      "size_bytes": 14,              // null when the archive does not state it
      "file_type": "regular",        // regular | directory | symlink | hardlink | socket | char | block | fifo | other
      "mode": 33188,                 // null when the archive does not state it
      "modified_utc": "1980-01-01T00:00:00Z",
      "encrypted": false,
      "flags": {"traversal_path": false, "absolute_path": false, "hidden_name": false,
                "unusual_path": false, "name_sanitized": false},
      "unusual_reasons": []
    }
  ]
}
```

The result of the **PDF engine** (`qpdf`) is the structure of the document.
It is a different structure, not the same keys with other values:

```jsonc
"result": {
  "pdf_version": "1.7",
  "page_count": 12,                  // null when the helper does not state it
  "encrypted": false,
  "linearized": false,
  "document_information": {"Title": "Example", "Author": "Examiner"}
}
```

The result of the **audio/video engine** (`mediainfo`, phase M14, isolated
`meowsec_media_helper.exe`) reports bounded container and stream metadata:

```jsonc
"result": {
  "general": {"format": "Wave", "duration_ms": 100, "overall_bit_rate": 1411200},
  "stream_counts": {"video": 0, "audio": 1, "text": 0, "other": 0},
  "video_streams": [],
  "audio_streams": [{"format": "PCM", "channels": 2, "sampling_rate": 44100}],
  "text_streams": [],
  "streaming": {"chunk_bytes": 65536, "bytes_fed": 17684, "seeks": 0, "budget_reached": false},
  "truncated": false
}
```

A consumer reads `engine` before it reads `result` (and preserves unknown
engines defensively). Full details are in `docs/FORMAT_INSPECTION.md` and
`docs/MEDIA_INSPECTION.md`.

The inspection never changes the hashes, the findings, the status of the
analysis or the exit code of the command. A file whose inspection failed is
still analysed completely.

### 3.3 `findings[]`

| Field | Type | Description |
| --- | --- | --- |
| `rule_id` | string | stable identifier, e.g. `MS-EXT-001` or `YARA-<rule name>` |
| `rule_name` | string | human readable rule name |
| `severity` | string | `info`, `low`, `medium`, `high`, `critical` |
| `category` | string | e.g. `extension-mismatch`, `entropy`, `yara` |
| `description` | string | what was observed |
| `evidence` | string | the concrete observation that triggered the rule |
| `rationale` | string | why the observation matters |
| `source` | string | `heuristic`, `yara`, `metadata` |

The `type` object of a file describes the **content**:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | the type id of the project (for example `png`, `pe`, `zip`); a format that the project does not know is reported as `libmagic:<mime type>` |
| `description` | string | the description of the format |
| `mime` | string | the MIME type of the content |
| `source` | string | the engine that identified the content: `libmagic` (the native engine), `magic` (the built-in signature table), `text-heuristic` or `none` |
| `confidence` | string | `high`, `medium`, `low`, `none` |
| `magic_offset`, `magic_hex` | number, string | the bytes of the signature (of the built-in table) or the first bytes of the file |

The file name extension is a separate concept: it appears in
`extension_mismatch` and is never used as a substitute for the content
identification.

The `evidence` field of a YARA finding names the engine that produced it:
`matched by the meowsec-libyara engine (rule file demo_markers.yar)` for the
native engine, `matched by the meowsec-builtin-yara engine` for the built-in
fallback. A finding of the fallback is therefore never mistaken for a finding
of the complete YARA implementation.
| `offset` | integer | byte offset, when the rule reports one |

A finding is an **indicator**, not a verdict. The GUI must present the
evidence and the rationale, and it must not label a file as "malware".

### 3.4 `summary`

| Field | Type | Description |
| --- | --- | --- |
| `files_analyzed` | integer | number of analysed files |
| `files_failed` | integer | files that could not be analysed |
| `files_partial` | integer | files that were only partially analysed |
| `total_bytes` | integer | sum of the analysed file sizes |
| `findings_total` | integer | number of findings across all files |
| `findings_by_severity` | object | `critical`, `high`, `medium`, `low`, `info` counters |
| `suspicious_files` | integer | files with at least one medium or higher finding |
| `verdict` | string | aggregated verdict |
| `duplicates.groups` | integer | number of duplicate groups |
| `duplicates.duplicate_files` | integer | number of files that are copies |
| `duplicates.redundant_bytes` | integer | bytes occupied by the copies |

## 4. The history report

```jsonc
{
  "schema_version": "1.0",
  "tool": { "name": "MeowSec", "version": "0.1.0" },
  "generated_at": "2026-11-22T09:31:59Z",
  "database_path": "C:\\Users\\...\\AppData\\Local\\MeowSec\\history.db",
  "available": true,
  "sqlite_version": "3.51.2",
  "recovered": false,                       // true after "history --recover"
  "damaged_database_backup": "",            // path of the moved damaged file
  "entries": [
    {
      "id": 5,
      "timestamp_utc": "2026-11-22T09:33:04Z",
      "command": "batch",
      "target": "C:\\Evidence",
      "sha256": "",                 // SHA-256 of the first result, if any
      "files_analyzed": 4,
      "findings": 3,
      "verdict": "suspicious",
      "report_path": "C:\\Reports\\evidence.json",
      "summary": { /* the summary object of the original report */ }
    }
  ],
  "entry_count": 1,
  "warnings": [],
  "errors": []
}
```

If the database cannot be opened, `available` is `false`, `errors` contains the
reason and the exit code is 5.

A damaged database is detected with `PRAGMA integrity_check` when the database
is opened. It is reported like any other error and it is never modified.
`meowsec history --recover` moves the damaged file aside (the file is kept,
its new name is reported in `damaged_database_backup`) and creates a new,
empty database with the current schema.

## 5. The dependency report

```jsonc
{
  "schema_version": "1.0",
  "tool": { "name": "MeowSec", "version": "0.1.0" },
  "generated_at": "2026-12-05T16:26:10Z",
  "dependencies": [
    { "name": "exiftool", "available": false, "path": "", "version": "",
      "purpose": "Metadata extraction (EXIF, XMP, document properties)", "message": "..." },
    { "name": "exiv2", "available": true,
      "path": "C:\\Tools\\MeowSec\\meowsec_exiv2_helper.exe", "version": "0.28.9",
      "purpose": "Image metadata extraction (EXIF, IPTC, XMP) via isolated helper", "message": "..." },
    { "name": "libmagic", "available": true,
      "path": "C:\\Tools\\MeowSec\\resources\\magic\\magic.mgc", "version": "5.46",
      "purpose": "File type identification from the content (magic database)", "message": "..." },
    { "name": "yara", "available": true, "path": "linked into the executable (libyara)",
      "version": "4.5.5", "purpose": "Pattern matching against YARA rules", "message": "..." },
    { "name": "libarchive", "available": true, "path": "linked into the executable (libarchive)",
      "version": "3.8.5", "purpose": "Read only listing of the entries of an archive", "message": "..." },
    { "name": "pe-parse", "available": true, "path": "linked into the executable (pe-parse)",
      "version": "2.1.1", "purpose": "Structural inspection of PE files", "message": "..." },
    { "name": "qpdf", "available": true,
      "path": "C:\\Tools\\MeowSec\\meowsec_pdf_helper.exe", "version": "12.3.2",
      "purpose": "Structural inspection of PDF documents", "message": "..." },
    { "name": "mediainfo", "available": true,
      "path": "C:\\Tools\\MeowSec\\meowsec_media_helper.exe", "version": "26.01",
      "purpose": "Structural container and stream metadata for audio and video files", "message": "..." },
    { "name": "sqlite", "available": true,
      "path": "C:\\Tools\\MeowSec\\sqlite3.dll", "version": "3.51.2",
      "purpose": "Investigation history storage", "message": "..." }
  ],
  "warnings": []
}
```

> **Note for GUI consumers:** Look up entries in `dependencies[]` by `name`
> (never by positional index). When optional `exiftool` is not installed
> (`available: false`), inspect `exiv2` alongside it — when `exiv2.available`
> is `true`, MeowSec extracts image EXIF/IPTC/XMP via `meowsec_exiv2_helper.exe`
> following `ExifTool -> Exiv2 -> built-in` precedence.

The `warnings` array of the `deps` report lists the problems of the rule set
(for example rules that cannot be parsed). It was added in M0; it is an
additive change, the schema version is unchanged.

## 6. Error semantics

| Situation | Where it appears | Exit code |
| --- | --- | --- |
| Unknown command / option | stderr | 2 |
| Target does not exist | stderr + no report | 3 |
| Target cannot be read | `results[].status = "failed"`, `status_message` | 3 (analyze) / 4 (batch) |
| One file of a batch fails | `errors[]`, `summary.files_failed` | 4 |
| `--max-files` reached | `truncated = true`, `errors[]` | 4 |
| Symlink skipped | `errors[]` ("symlink skipped: ...") | 4 |
| A YARA rule cannot be parsed | `warnings[]` ("rule file <name>:<line>: ...", native engine) or ("... rule 'X' was skipped: ...", built-in engine) | 0 |
| The pattern scanner fails at runtime | `warnings[]` (scanner error) | 0 |
| ExifTool missing | `dependencies[]`, `warnings[]`, `metadata.provider` | 0 |
| YARA missing | `dependencies[]` (the built-in fallback engine is used and named as such) | 0 |
| SQLite missing | `history.errors[]` | 5 |
| Report cannot be written | stderr | 5 |
| Partial analysis of a single file | `results[].status = "partial"`, `results[].status_message` | 4 |

## 7. Compatibility rules

* New fields may be added to any object without changing `schema_version`.
* Removing a field, renaming a field or changing its type requires a new
  `schema_version`.
* A consumer **ignores the fields that it does not know** and never fails
  because of them. That is the rule that makes the version 1.1 readable by
  a consumer of the version 1.0 and a document of the version 1.0 readable
  by a consumer of the version 1.1.
* The order of the keys in the JSON objects is stable but must not be
  relied upon; the order of the arrays is significant
  (`results` follows the scan order, `findings` are sorted by severity,
  `duplicate_groups` are sorted by digest).
* `analyze` entries are stored in the history with the command name `analyze`,
  `batch` entries with `batch`.

## 8. The forensic integrity documents (phase M7)

The five commands of phase M7 produce their own documents. The report of
`analyze` and `batch` was **not** changed by phase M7; since phase M8.3 it
carries the version `1.1` with the optional format inspection (section
3.2). The documents of phase M7 keep their own version `1.0`.

The full description (the canonical serialisation of the custody events, the
semantics of the Windows timestamps, the limits) is in
`docs/FORENSIC_INTEGRITY.md`.

### 8.1 `manifest`

```json
{
  "schema_version": "1.0",
  "manifest_type": "meowsec-evidence-manifest",
  "manifest_version": "1.0",
  "registration": {"evidence_id": "EV-...", "registered_utc": "2026-11-22T17:26:16.425Z",
                    "actor": "examiner", "tool": {"name": "MeowSec", "version": "0.1.0"}},
  "evidence": {"original_path": "C:\\Evidence\\a.pdf", "filename": "a.pdf", "size_bytes": 51200,
               "file_system": "NTFS",
               "hashes": {"sha256": "...", "md5": "...", "computed": true},
               "type": {"id": "pdf", "description": "...", "mime_type": "application/pdf",
                        "source": "libmagic", "identified": true},
               "attributes": ["archive"], "alternate_data_streams": []},
  "timeline": {"...": "see 8.5"},
  "errors": [], "warnings": [], "disclaimer": ["..."]
}
```

### 8.2 `custody`

```json
{
  "schema_version": "1.0", "tool": {"name": "MeowSec", "version": "0.1.0"},
  "generated_at": "2026-11-22T17:26:16Z",
  "command": {"name": "custody", "arguments": ["..."]},
  "event": {"sequence": 2, "event_id": "EVT-...", "event_utc": "2026-11-22T17:26:16.425Z",
            "event_category": "analysed", "actor": "examiner", "operation": "analyse", "outcome": "success",
            "note": "", "previous_hash": "...", "event_hash": "...", "evidence_ids": ["EV-..."]}
}
```

### 8.3 `custody-verify`

```json
{
  "schema_version": "1.0", "tool": {...}, "generated_at": "...",
  "command": {"name": "custody-verify", "arguments": ["..."]},
  "custody_chain": {"ledger": "C:\\Cases\\custody.jsonl", "valid": true, "status": "ok",
                    "message": "the chain of 2 events is intact", "event_count": 2,
                    "head_sequence": 2, "head_hash": "...", "problems": []},
  "notes": ["The chain detects changes relative to a trustworthy checkpoint. It is not a digital signature ..."]
}
```

The `status` of the chain is one of `ok`, `empty`, `missing`, `unreadable`,
`malformed`, `partial-write`, `sequence-gap`, `duplicate-sequence`,
`duplicate-event-id`, `broken-link`, `hash-mismatch`, `invalid-genesis`.

### 8.4 `verify`

```json
{
  "schema_version": "1.0", "document_type": "meowsec-verification",
  "manifest": {"path": "C:\\Cases\\a.manifest.json", "valid": true, "error": ""},
  "evidence": {"evidence_id": "EV-...", "recorded_path": "C:\\Evidence\\a.pdf",
               "checked_path": "C:\\Evidence\\a.pdf"},
  "checks": [{"id": "sha256", "status": "passed", "detail": "the SHA-256 digest matches the manifest"}],
  "custody_chain": {"checked": true, "valid": true, "status": "ok", "...": "..."},
  "notes": ["..."], "status": "verified",
  "disclaimer": ["..."], "generated_at": "...", "command": {"name": "verify", "arguments": ["..."]}
}
```

`checks[].status` is `passed`, `failed`, `skipped` or `warning`. The
`status` of the document is `verified`, `changed`, `missing`, `unreadable`,
`invalid-manifest`, `invalid-custody-chain` or `incomplete`.

### 8.5 `timeline`

```json
{
  "schema_version": "1.0", "tool": {...}, "generated_at": "...",
  "command": {"name": "timeline", "arguments": ["..."]},
  "timeline": {
    "file_system": "NTFS", "timestamps_are_utc": true,
    "entries": [{"kind": "mtime", "label": "Last write time", "available": true,
                 "utc": "2026-11-22T17:24:44.127Z", "local_time": "2026-11-22T18:24:44",
                 "utc_offset": "+00:00", "timezone": "UTC",
                 "source": "GetFileInformationByHandleEx(FileBasicInfo).LastWriteTime",
                 "semantics": "the last time the content of the file was written",
                 "confidence": "high", "note": "..."}],
    "notes": []
  },
  "disclaimer": ["..."]
}
```

`kind` is `mtime`, `atime`, `ctime` or `btime`. `utc` is `null` when the
file system does not deliver the value or stores it in local time;
`available` is `false` in that case. `confidence` is `high`, `medium`, `low`
or `none`.

---

## 9. The document families of the content analyses (phase M11)

The two commands `strings` and `entropy` produce two **new document
families**. They use the envelope of the released reports and add the key
`document_type`. The report of `analyze` and of `batch` was **not** changed
by phase M11: it keeps the version `1.1` and its key set is unchanged.

| The family | The command | The schema version |
| --- | --- | --- |
| `meowsec-strings` | `strings` | `1.0` |
| `meowsec-entropy` | `entropy` | `1.0` |

The rules of the compatibility apply to them as well: a new key may be added
without a new version, a removed or renamed key needs a new version.

### 9.1 `meowsec-strings`

```json
{
  "document_type": "meowsec-strings",
  "schema_version": "1.0",
  "tool": {"name": "MeowSec", "version": "0.1.0", "tagline": "..."},
  "generated_at": "2026-11-25T13:58:30Z",
  "command": {"name": "strings", "arguments": ["..."]},
  "target": {"path": "C:\Cases\sample.bin", "size_bytes": 33, "sha256": "..."},
  "options": {"min_length": 4, "max_strings": 10000, "max_string_bytes": 4096,
              "max_file_bytes": 1073741824},
  "engine": {"name": "strings", "version": "0.1.0"},
  "status": "ok",
  "strings": [{"offset": 0, "byte_length": 15, "char_length": 15, "encoding": "ascii",
               "text": "MeowSec strings", "truncated": false}],
  "encoding_counts": {"ascii": 2, "utf-8": 0, "utf-16le": 0, "utf-16be": 0},
  "truncated": false,
  "summary": {"total_strings": 2, "truncated_strings": 0, "skipped_candidates": 1,
              "bytes_scanned": 33, "output_bytes": 287},
  "limits": {"min_length": 4, "max_strings": 10000, "max_string_bytes": 4096,
             "max_output_bytes": 10485760, "max_file_bytes": 1073741824},
  "warnings": [], "errors": [],
  "disclaimer": {"statement": "..."}
}
```

`offset` is the **byte** offset in the file, zero based. `encoding` is
`ascii`, `utf-8`, `utf-16le` or `utf-16be`. `byte_length` and `char_length`
describe the whole region, `text` is its representation, cut at
`--max-string-bytes` when `truncated` is `true`.

### 9.2 `meowsec-entropy`

```json
{
  "document_type": "meowsec-entropy",
  "schema_version": "1.0",
  "tool": {"name": "MeowSec", "version": "0.1.0", "tagline": "..."},
  "generated_at": "2026-11-25T13:58:31Z",
  "command": {"name": "entropy", "arguments": ["..."]},
  "target": {"path": "C:\Cases\sample.bin", "size_bytes": 33, "sha256": "..."},
  "options": {"block_size": 4096, "max_blocks": 4096, "max_file_bytes": 1073741824},
  "engine": {"name": "entropy", "version": "0.1.0"},
  "status": "ok",
  "whole_file": {"entropy": 4.0289, "size_bytes": 33},
  "blocks": [{"offset": 0, "size_bytes": 33, "entropy": 4.0289}],
  "summary": {"min": 4.0289, "max": 4.0289, "mean": 4.0289, "stddev": 0.0,
              "histogram": [{"lower_bound": 0.0, "upper_bound": 0.25, "count": 0}],
              "total_blocks": 1},
  "sampled": false,
  "limits": {"block_size": 4096, "max_blocks": 4096, "max_file_bytes": 1073741824},
  "warnings": [], "errors": [],
  "disclaimer": {"statement": "..."}
}
```

The entropies are in bits per byte (0.0 to 8.0) and are rounded to four
decimals. The summary describes **all** the blocks of the file, also when
only a sample is reported (`sampled` is `true`).

### 9.3 The status of the two documents

The status uses the released vocabulary: `ok`, `partial`, `unsupported`,
`malformed`, `size-limit-exceeded`, `timeout`, `tool-unavailable`, `failed`.
The two engines use `ok`, `partial`, `size-limit-exceeded` and `failed`.

**The status and the exit code are two different things.** A truncated list
is a complete command: the exit code is 0 and the status is `partial`.


---

## 10. The document family of the PE inspection (phase M12)

The command `pe` builds the document `meowsec-pe`. It is a new family with
its own schema version; the analysis report keeps its version 1.1 and its
key set.

```json
{
  "document_type": "meowsec-pe",
  "schema_version": "1.0",
  "tool": {"name": "MeowSec", "version": "0.1.0", "tagline": "..."},
  "generated_at": "2026-11-30T22:28:45Z",
  "command": {"name": "pe", "arguments": ["C:\Cases\setup.exe", "--compact"]},
  "target": {"path": "C:\Cases\setup.exe", "size_bytes": 74752, "sha256": "..."},
  "options": {"max_imports": 4096, "max_exports": 4096, "max_resources": 1024,
              "max_file_bytes": 67108864},
  "engine": {"name": "pe-parse", "version": "2.1.1"},
  "status": "ok",
  "dos_header": {"e_magic": "MZ", "e_lfanew": 264},
  "coff_header": {"machine": "0x8664", "machine_name": "x64", "number_of_sections": 6,
                  "time_date_stamp": 1795381717, "time_date_stamp_utc": "2026-11-22T21:08:37Z",
                  "characteristics": 34,
                  "characteristics_flags": ["EXECUTABLE_IMAGE", "LARGE_ADDRESS_AWARE"],
                  "size_of_optional_header": 240},
  "optional_header": {"magic": "0x020B", "format": "PE32+", "linker_version": "14.44",
                      "size_of_code": 40960, "size_of_initialized_data": 34304,
                      "size_of_uninitialized_data": 0, "address_of_entry_point": 38492,
                      "base_of_code": 4096, "image_base": 5368709120,
                      "image_base_hex": "0x0000000140000000", "section_alignment": 4096,
                      "file_alignment": 512, "size_of_image": 90112, "size_of_headers": 1024,
                      "checksum": 0, "subsystem": 3, "subsystem_name": "WINDOWS_CUI",
                      "dll_characteristics": 33120,
                      "dll_characteristics_flags": ["HIGH_ENTROPY_VA", "DYNAMIC_BASE",
                                                   "NX_COMPAT", "TERMINAL_SERVER_AWARE"],
                      "size_of_stack_reserve": 1048576, "size_of_stack_commit": 4096,
                      "size_of_heap_reserve": 1048576, "size_of_heap_commit": 4096,
                      "number_of_rva_and_sizes": 16},
  "entry_point": {"rva": 38492, "va": 5368747612, "section": ".text",
                  "in_executable_section": true},
  "sections": {"count": 6, "total_count": 6, "truncated": false,
               "entries": [{"name": ".text", "virtual_address": 4096, "virtual_size": 40827,
                            "raw_offset": 1024, "raw_size": 40960, "characteristics": 1610612768,
                            "flags": ["CODE", "MEM_EXECUTE", "MEM_READ"],
                            "raw_range_within_file": true}]},
  "data_directories": [{"index": 0, "name": "EXPORT", "virtual_address": 0, "size": 0,
                        "mapped": true}],
  "security_directory": {"present": false, "file_offset": null, "size": null,
                          "within_file": null},
  "tls_directory": {"present": false, "start_address_of_raw_data": null,
                    "end_address_of_raw_data": null, "address_of_index": null,
                    "address_of_callbacks": null, "size_of_zero_fill": null,
                    "characteristics": null, "callback_count": 0, "callbacks_truncated": false,
                    "callbacks": []},
  "imports": {"dll_count": 11, "function_count": 3, "total_function_count": 3,
              "truncated": false,
              "dlls": [{"name": "KERNEL32.DLL",
                        "functions": [{"name": "CreateFileW", "by_ordinal": false,
                                       "ordinal": null, "iat_rva": 45768}]}]},
  "exports": {"count": 0, "total_count": 0, "truncated": false, "module_name": null,
              "entries": []},
  "resources": {"count": 1, "total_count": 1, "truncated": false,
                "entries": [{"type": 24, "type_name": "RT_MANIFEST", "name": null,
                             "language": 1033, "codepage": 0, "rva": 82016, "size": 381}]},
  "debug_directory": [{"type": 13, "type_name": "POGO", "characteristics": 0,
                       "time_date_stamp": 1795381717,
                       "time_date_stamp_utc": "2026-11-22T21:08:37Z", "version": "0.0",
                       "size_of_data": 720, "address_of_raw_data": 62164,
                       "pointer_to_raw_data": 59092, "within_file": true}],
  "rich_header": {"present": true, "valid": true, "checksum": 213314572,
                  "decryption_key": 213314572,
                  "entries": [{"product_id": 147, "build_number": 30729, "count": 12,
                               "object_type": "[IMP]",
                               "product_name": "VS2008 v9.0 SP1 build 30729"}]},
  "anomalies": [],
  "dependencies": [],
  "warnings": [], "errors": [],
  "disclaimer": {"statement": "..."}
}
```

### 10.1 The rules of the document

* **The values keep their unit.** The offsets and the sizes are bytes, the
  addresses are relative virtual addresses (RVA) or virtual addresses (VA),
  the timestamps are seconds since the epoch. The hexadecimal form of the
  image base is an additional field (`image_base_hex`), never a replacement.
* **A field that was not read is `null`, a field that is zero is `0`.** The
  difference matters: a TLS directory without callbacks has
  `"callback_count": 0`, a file without a TLS directory has
  `"present": false` and `null` in the fields of the directory.
* **The counts are always complete.** `total_function_count`, `total_count`
  and `count` report the number of the entries of the file, also when the
  list was cut (`truncated` is `true`).
* **The anomalies are observations.** They describe the bytes of the file.
  They are never a verdict and never a score.
* **The status and the exit code are two different things.** The exit code
  is 0 as long as a document was produced; the status says how complete it
  is.

### 10.2 The status of the document

The status uses the released vocabulary of the format engines: `ok`,
`partial`, `unsupported`, `malformed`, `size-limit-exceeded`, `timeout`,
`tool-unavailable`, `failed`. The PE engine uses `ok`, `partial`,
`unsupported`, `malformed`, `size-limit-exceeded`, `tool-unavailable` and
`failed`.

A file that is not a PE image is `unsupported` and not an error; a damaged
PE image is `malformed`. Both are results with the exit code 0.

---

## 11. The document family of the file carving (phase M15)

The command `carve` builds the document `meowsec-carving` (schema `1.0`). The
`analyze` and `batch` reports stay at schema `1.1` with an unchanged key set.

```json
{
  "document_type": "meowsec-carving",
  "schema_version": "1.0",
  "tool": {"name": "MeowSec", "version": "0.1.0", "tagline": "..."},
  "generated_at": "2026-12-05T15:48:00Z",
  "command": {"name": "carve", "arguments": ["C:\\Cases\\disk_chunk.bin", "--compact"]},
  "target": {"path": "C:\\Cases\\disk_chunk.bin", "size_bytes": 4096, "sha256": "..."},
  "options": {
    "formats": ["jpeg", "png", "pdf", "zip", "gif", "bmp"],
    "max_candidates": 1000, "max_candidate_bytes": 104857600,
    "max_export_bytes": 536870912, "max_file_bytes": 1073741824,
    "export_requested": false, "export_all": false,
    "export_ids": [], "output_dir": null
  },
  "engine": {"name": "carver", "version": "0.1.0"},
  "status": "ok",
  "summary": {
    "bytes_scanned": 4096, "candidates_total": 1, "candidates_valid": 1,
    "candidates_incomplete": 0, "candidates_malformed": 0,
    "candidates_size_limit_exceeded": 0, "candidates_overlapping": 0,
    "by_format": {"jpeg": 0, "png": 1, "pdf": 0, "zip": 0, "gif": 0, "bmp": 0},
    "exports_attempted": 0, "exports_succeeded": 0, "exports_skipped": 0,
    "exports_failed": 0, "exported_bytes": 0,
    "candidate_limit_reached": false, "input_limit_exceeded": false,
    "export_budget_exceeded": false
  },
  "candidates": [{
    "id": "CARVE-0001", "format": "png", "extension": "png",
    "offset": 64, "size_bytes": 67, "end_marker_found": true,
    "end_marker": "IEND", "validation_status": "valid",
    "validation_reason": "PNG signature, IHDR, all chunk CRC32 checksums, and IEND footer validated",
    "overlaps_earlier": false, "overlapping_candidate_id": null, "limitations": []
  }],
  "exports": [],
  "limits": {
    "max_candidates": 1000, "max_candidate_bytes": 104857600,
    "max_export_bytes": 536870912, "max_file_bytes": 1073741824
  },
  "limitations": ["..."],
  "dependencies": [],
  "warnings": [], "errors": [],
  "disclaimer": {"statement": "..."}
}
```

### 11.1 Candidate and export statuses

* Document `status`: `ok`, `partial`, `size-limit-exceeded`, or `failed`.
* `candidates[].validation_status`: `valid`, `incomplete`,
  `size-limit-exceeded`, or `malformed`.
* `exports[].status`: `exported`, `skipped-not-valid`, `skipped-overlapping`,
  `skipped-size-limit`, `skipped-export-budget`, `already-exists`, or
  `write-error`.
* Exported files always carry their generated `output_path`, streaming
  `sha256`, and `bytes_written`. Existing files are never overwritten. See
  [`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md).
