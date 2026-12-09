# MeowSec - CLI reference

The complete reference of the command line of `meowsec.exe`. Every statement
in this document was checked against the implementation
(`src/cli/cli_options.cpp`, `src/cli/main.cpp`, `src/reporting/report_generator.cpp`)
and against real runs of the binary in the development build.

Related documents:

* [`API_CONTRACT.md`](API_CONTRACT.md) - the JSON contract in detail
* [`QT_INTEGRATION.md`](QT_INTEGRATION.md) - the QProcess contract for the GUI
* [`INTEGRATION_HANDOFF.md`](INTEGRATION_HANDOFF.md) - the checklist for the GUI partner
* [`qt_examples/`](qt_examples/) - the ten Qt 6 example programs

---

## 1. General behaviour

| Property | Value |
| --- | --- |
| Streams | **stdout** carries exactly one JSON document (except `--help`). **stderr** carries the progress lines and the diagnostics. The two are never mixed. |
| Diagnostics prefix | every operational message on stderr starts with `meowsec: ` |
| Progress | one line per file during a scan, e.g. `meowsec: analysing <path> (12/340)` |
| Quiet | `-q` / `--quiet` suppresses the progress lines; the diagnostics and the error messages stay |
| Pretty print | `--pretty` (default) indents the JSON with two spaces; `--compact` prints it on one line |
| Encoding | stdout is UTF-8 without a byte order mark |
| Writes | the backend never writes to the analysed file, never extracts an archive, never executes an evidence file |
| Working directory | irrelevant for the analysis; the magic database, the YARA rules, and all helper executables (`meowsec_pdf_helper.exe`, `meowsec_exiv2_helper.exe`, `meowsec_media_helper.exe`) are resolved relative to the executable |
| Report file | `-o` / `--output` writes **the same document** to a file; the JSON still goes to stdout. The file is always written pretty-printed (two spaces) with a trailing newline, independently of `--compact`. |

### 1.1 Exit codes

The exit code is the primary signal for the calling program. It is part of the
public contract and does not change between the versions.

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | success | the command completed |
| 1 | internal error | an unexpected error inside the backend |
| 2 | invalid usage | the arguments are wrong; nothing was analysed |
| 3 | target error | the target does not exist, is not a regular file, or the analysis of it failed |
| 4 | partial success | the analysis is incomplete; the report states why in `errors`. **See the note below**: a file of a `batch` scan that could only be read partially does **not** change the exit code. |
| 5 | output error | the report or the database could not be written |
| 6 | verification failed | the verification found a discrepancy |

**Exit code 0 does not mean "the file is safe".** It means that the analysis
ran. The content of the report carries the findings.

**The exit code 4 has two causes** for `analyze` and `batch`: the analysis
itself was incomplete, or the investigation history could not be written
(the report file was written and is complete in the second case; the reason
is on stderr: `meowsec: the investigation history could not be stored: ...`).
Both are "the result is usable, but something did not work".

**A file of a `batch` scan that could only be read partially does not
change the exit code.** Such a file gets the status `partial` in its entry
of `results` and is counted in `summary.files_partial`; the scan itself was
complete, so the exit code stays 0. A consumer of the report therefore has
to read `summary.files_partial` and the status of every entry - the exit
code alone does not tell whether every file was analysed. This is the
documented behaviour (the finding F-5 of the validation matrix, unresolved
by decision) and it is described in
[`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) §4.

### 1.2 The rules for the exit code, per command

| Command | 0 | 1 | 2 | 3 | 4 | 5 | 6 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `analyze` | analysis complete | internal error | bad arguments | the file is missing, is not a regular file, or the analysis failed | the analysis is partial **or the history could not be stored** | the report file could not be written | - |
| `batch` | scan complete | internal error | bad arguments, and a target that is not a folder | the folder is missing | the scan is incomplete (`--max-files` reached, a directory could not be read, a symbolic link was skipped) **or the history could not be stored** | the report file could not be written | - |
| `history` | the history was read or changed | - | bad arguments | - | the history could not be stored | the report file could not be written | - |
| `deps` | the status was written | - | bad arguments | - | - | the report file could not be written | - |
| `version` | always | - | - | - | - | - | - |
| `manifest` | the manifest was created | - | bad arguments | the file is missing | - | the report or the ledger could not be written | the chain is broken, the registration was not written |
| `custody` | the event was appended | - | bad arguments | - | - | the ledger could not be opened or written | the chain is broken, the event was not written |
| `custody-verify` | the chain is intact or empty | - | bad arguments | the ledger does not exist | - | - | the chain is broken or the head differs from the checkpoint |
| `verify` | the evidence matches the manifest | internal error | bad arguments | the evidence or the manifest is missing or unreadable | the verification is incomplete | - | the evidence changed, the manifest is invalid or the chain is broken |
| `timeline` | the timeline was written | - | bad arguments | the file is missing | - | - | - |
| `strings` | the document was produced (also when its status is `partial`) | internal error | bad arguments | the file is missing, is not a regular file, or could not be read | the history could not be stored | the report file could not be written | - |
| `entropy` | the document was produced (also when its status is `partial`) | internal error | bad arguments | the file is missing, is not a regular file, or could not be read | the history could not be stored | the report file could not be written | - |
| `pe` | the document was produced (also when the file is not a PE image or when it is damaged) | internal error | bad arguments | the file is missing, is not a regular file, or could not be read | the history could not be stored | the report file could not be written | - |
| `carve` | scan or export completed without collision/write errors (check JSON `status`) | internal error | bad arguments (including export without `--output-dir`) | the file is missing, is not a regular file, or could not be read | existing file preserved (`already-exists`), unknown export ID, or per-candidate export error | `--output-dir` cannot be created/invalid or `-o` failed | - |

---

## 2. The global options

| Option | Argument | Applies to | Meaning |
| --- | --- | --- | --- |
| `-o`, `--output` | a file path | all commands | write the JSON report to that file **in addition** to stdout |
| `--history-db` | a file path | `history`, `analyze`, `batch`, `manifest`, `verify` | the SQLite database of the investigation history; the default is `%LOCALAPPDATA%\MeowSec\history.db`, the environment variable `MEOWSEC_HISTORY_DB` overrides it. `analyze` and `batch` write their entry into it. |
| `--max-files` | a number | `batch` | stop the scan after this many files; the report sets `truncated` to `true` |
| `--limit` | a number | `history` | the number of entries to show (default 20) |
| `--clear` | - | `history` | delete all stored entries (the history is emptied, not the tool) |
| `--recover` | - | `history` | move a damaged database aside and create a new one; the damaged file is **kept** as `*.damaged` |
| `--no-recursive` | - | `batch` | do not descend into subdirectories (the default is recursive) |
| `--recursive` | - | `batch` | descend into subdirectories (the default) |
| `--skip-hidden` | - | `batch` | skip hidden files and directories |
| `--follow-symlinks` | - | `batch` | follow symbolic links (off by default: a link can leave the evidence folder) |
| `--owner` | - | `analyze`, `batch` | resolve the owner account of every file (slower) |
| `--no-hashes` | - | `analyze`, `batch` | skip the hashing step; the hash fields are then empty and `hashes.computed` is `false` |
| `--no-metadata` | - | `analyze`, `batch` | skip the metadata extraction |
| `--no-detection` | - | `analyze`, `batch` | skip the detection rules; the report then contains no findings |
| `--pretty` | - | all commands | pretty print the JSON (the default) |
| `--compact` | - | all commands | print the JSON on a single line |
| `-q`, `--quiet` | - | all commands | suppress the progress lines on stderr |
| `--min-length <n>` | a number | `strings` | the minimum number of characters of a reported string (default 4, range 1 to 4096) |
| `--max-strings <n>` | a number | `strings` | the maximum number of reported strings (default 10000, range 1 to 1000000) |
| `--max-string-bytes <n>` | a number | `strings` | the maximum number of bytes of the text of one string (default 4096, range 64 to 1048576) |
| `--block-size <n>` | a number | `entropy` | the size of a block in bytes (default 4096, range 512 to 1048576, a power of two) |
| `--max-blocks <n>` | a number | `entropy` | the maximum number of reported blocks (default 4096, range 1 to 1048576) |
| `--max-file-bytes <n>` | a number | `strings`, `entropy`, `pe` | the maximum size of the analysed input (default 1073741824 for `strings` and `entropy`, 67108864 for `pe`, 0 means unlimited) |
| `--max-imports <n>` | a number | `pe` | the maximum number of reported imported functions (default 4096, range 1 to 1000000) |
| `--max-exports <n>` | a number | `pe` | the maximum number of reported exported functions (default 4096, range 1 to 1000000) |
| `--max-resources <n>` | a number | `pe` | the maximum number of reported resources (default 1024, range 1 to 1000000) |

### 2.1 The options of the forensic integrity family

| Option | Argument | Applies to | Meaning |
| --- | --- | --- | --- |
| `--manifest` | a file path | `verify` (required) | the manifest of the evidence |
| `--ledger` | a file path | `custody`, `custody-verify`, `verify`, `manifest` | the chain of custody: a text file with one event per line |
| `--evidence` | an identifier | `custody` | the identifier of the evidence; the option may be repeated |
| `--evidence` | a **path** | `verify` | the current path of the evidence, when the file was moved after the registration. The same option means an identifier for `custody` and a path for `verify`. |
| `--event` | a type | `custody` (required) | the type of the event, e.g. `registered`, `collected`, `transferred`, `examined`; the value is free text |
| `--actor` | a name | `custody`, `manifest` | the operator or the system that acts |
| `--operation` | a text | `custody`, `manifest` | what was done |
| `--outcome` | a text | `custody`, `manifest` | the result of the operation |
| `--note` | a text | `custody` | a free text note |
| `--expect-hash` | a hash | `custody-verify`, `verify` | the expected head of the chain: a checkpoint |

### 2.2 Parsing rules

* The command is the first argument. `help`, `--help`, `-h` and `/?` print the
  help text; `version`, `--version` and `-v` print the version document.
* An unknown command is a usage error (exit code 2):
  `unknown command 'x'. Run 'meowsec --help' for the list of supported commands.`
* An unknown option is a usage error (exit code 2):
  `unknown option '--x'. Run 'meowsec --help' for the list of options.`
* An option without its value is a usage error:
  `the option '--output' requires a value`
* An unexpected positional argument is a usage error:
  `unexpected argument 'x'`
* The order of the options is free. The options may appear before or after the
  target.
* The target of `analyze`, `batch`, `manifest`, `timeline`, `strings`,
  `entropy`, `custody` and `custody-verify` is the first positional argument.
  `history`, `deps` and `version` have no target.
* There are **no** abbreviations: `--max` is not `--max-files`.
* There is **no** `--` separator: a file whose name starts with a dash cannot
  be analysed directly. Workaround: use the short path of the file or change
  the name. This is a known limitation of the current parser.

---

## 3. `analyze <file>` - analyse a single file

Analyses one file and prints the report of the analysis.

```
meowsec analyze <file> [options]
```

Required: the path of the file. Optional: all global options except
`--max-files`, `--limit`, `--clear` and `--recover`.

```powershell
meowsec analyze "C:\Cases\2026-014\sample.zip" --compact
meowsec analyze "C:\Cases\2026-014\bild-ä½.jpeg" --pretty
meowsec analyze "C:\Cases\2026-014\file.exe" --output report.json --compact
```

### 3.1 The document

The envelope (see [`API_CONTRACT.md`](API_CONTRACT.md) §1) plus a `results`
array with one entry:

| Field | Type | Meaning |
| --- | --- | --- |
| `path` | string | the absolute path of the file |
| `name` | string | the file name |
| `extension` | string | the extension, with the dot |
| `size_bytes` | number | the size of the file |
| `timestamps` | object | `created_utc`, `modified_utc`, `accessed_utc` (ISO 8601) |
| `attributes` | object | the Windows file attributes as booleans plus a `list` of names |
| `owner` | string | the owner account, empty when `--owner` was not used |
| `alternate_data_streams` | array | the names of the NTFS alternate data streams |
| `type` | object | `id`, `description`, `mime`, `source`, `confidence`, `magic_offset`, `magic_hex`. The `source` names the engine that identified the content: `libmagic` for the native file type engine, `magic` for the built-in signature table (the fallback), `text-heuristic` for a plain text file that was recognised heuristically |
| `extension_mismatch` | object | `mismatched`, `declared_extension`, `declared_type`, `detected_type_id`, `detected_type`, `explanation` |
| `hashes` | object | `sha256`, `md5`, `computed` |
| `metadata` | object | `provider`, `extracted`, `fields` (object), `notes` (array of strings) |
| `findings` | array | one object per indicator, see below |
| `verdict` | string | `not-suspicious`, `suspicious`, `highly-suspicious` or `none` |
| `status` | string | `ok`, `partial` or `failed` |
| `status_message` | string | the reason of a partial or failed analysis |
| `duration_ms` | number | the duration of the analysis of this file |
| `format_extraction` | object | **only since the schema 1.1**, see §3.2. The key is **omitted** when no optional engine applies to the file (for example for a JPEG). |

A finding:

| Field | Type | Meaning |
| --- | --- | --- |
| `rule_id` | string | the identifier of the rule, e.g. `demo_marker` |
| `rule_name` | string | the readable name of the rule |
| `severity` | string | `info`, `low`, `medium`, `high` or `critical` |
| `category` | string | the category of the rule |
| `description` | string | what the rule looks for |
| `evidence` | string | the matching part of the file |
| `rationale` | string | why it is an indicator |
| `source` | string | `builtin-rules`, `yara` or `mini-yara` |

### 3.2 `format_extraction` (schema 1.1)

Present only when an optional engine applies to the file. The engine is
chosen by the detected **content**, not by the extension.

| Field | Type | Meaning |
| --- | --- | --- |
| `status` | string | one of `ok`, `partial`, `unsupported`, `malformed`, `size-limit-exceeded`, `timeout`, `tool-unavailable`, `failed` |
| `engine` | string | `libarchive` or `qpdf` |
| `engine_version` | string | the version of the engine, `null` if it is unknown |
| `result` | object or `null` | the engine specific result; `null` when the engine produced nothing |
| `errors` | array of strings | the errors of the engine |
| `notes` | array of strings | the notes of the engine |

The result of `libarchive`:

| Field | Type | Meaning |
| --- | --- | --- |
| `archive_format` | string | the format as libmagic names it, e.g. `ZIP 2.0 (uncompressed)` |
| `compression_filter` | string | the compression, e.g. `none`, `deflate` |
| `entry_count` | number | the number of the entries that are listed |
| `reported_entry_count` | number | the number of entries the archive claims to have; present only when it differs from `entry_count` (truncation) |
| `entries_truncated` | boolean | `true` when the archive has more than 1000 entries and the list was cut |
| `entries` | array | the entries, see below |

An entry of `libarchive`:

| Field | Type | Meaning |
| --- | --- | --- |
| `path` | string | the name of the entry, as it is stored in the archive |
| `size_bytes` | number or `null` | the uncompressed size |
| `file_type` | string | `regular`, `directory`, `symlink` or `other` |
| `mode` | number or `null` | the unix mode of the entry |
| `modified_utc` | string or `null` | the modification time of the entry, ISO 8601 UTC |
| `encrypted` | boolean | `true` when the entry is encrypted |
| `flags` | object | `traversal_path`, `absolute_path`, `hidden_name`, `unusual_path`, `name_sanitized` (booleans) |
| `unusual_reasons` | array of strings | the reasons why the name is unusual |

The result of `qpdf`:

| Field | Type | Meaning |
| --- | --- | --- |
| `pdf_version` | string | e.g. `1.7` |
| `page_count` | number or `null` | the number of pages |
| `encrypted` | boolean or `null` | `true` when the document is encrypted |
| `linearized` | boolean or `null` | `true` when the document is linearized |
| `document_information` | object | the document information dictionary of the PDF |

No entry of an archive is ever extracted, and no page of a PDF is ever
rendered.

The precedence of the status values, from the most severe:
`size-limit-exceeded` > `tool-unavailable` > `timeout` > `failed` >
`malformed` / `unsupported` / `partial` > `ok`.

---

## 4. `batch <folder>` - analyse a folder

Analyses every file of a folder, recursively by default.

```
meowsec batch <folder> [options]
```

Required: the path of the folder. Optional: `--max-files`, `--skip-hidden`,
`--follow-symlinks`, `--no-recursive` / `--recursive`, `--owner`,
`--no-hashes`, `--no-metadata`, `--no-detection`, `--quiet`, `--output`.

```powershell
meowsec batch "C:\Cases\2026-014" --compact --max-files 5000
meowsec batch "C:\Cases\2026-014" --skip-hidden --no-recursive --compact
```

The document is the envelope plus:

| Field | Type | Meaning |
| --- | --- | --- |
| `results` | array | one entry per file, the same structure as in `analyze` |
| `summary` | object | `files_analyzed`, `files_failed`, `files_partial`, `total_bytes`, `findings_total`, `findings_by_severity` (an object with `critical`, `high`, `medium`, `low`, `info`), `suspicious_files`, `verdict`, `duplicates` (an object with `groups`, `duplicate_files`, `redundant_bytes`) |
| `duplicate_groups` | array | the groups of identical files: `sha256`, `size_bytes`, `redundant_bytes`, `files` (the paths) |
| `directories_visited` | number | the number of visited directories |
| `truncated` | boolean | `true` when `--max-files` stopped the scan |

The scan is bounded by `--max-files`; there is **no** limit for the total
size of the report. A folder with 50 archives of 1000 entries each produces
a report of about 165 MB. A GUI should therefore use `--max-files` and read
the report only after the process has finished.

---

## 5. `history` - the investigation history

Shows the entries of the SQLite history.

```
meowsec history [--limit <n>] [--clear] [--recover] [--history-db <file>]
```

| Field | Type | Meaning |
| --- | --- | --- |
| `database_path` | string | the database that was used |
| `available` | boolean | `false` when the database could not be opened (e.g. a newer schema) |
| `sqlite_version` | string | the version of SQLite |
| `recovered` | boolean | `true` when a damaged database was moved aside |
| `damaged_database_backup` | string | the path of the moved aside file |
| `entries` | array | the stored entries, newest first |
| `entry_count` | number | the number of entries shown |

An entry of the history:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | number | the identifier in the database |
| `timestamp_utc` | string | the time of the entry, ISO 8601 UTC |
| `command` | string | the command that was run (`analyze` or `batch`) |
| `target` | string | the analysed target |
| `sha256` | string | the hash of the report, empty when the hashes were skipped |
| `files_analyzed` | number | the number of analysed files |
| `findings` | number | the number of findings |
| `verdict` | string | the verdict of the run |
| `report_path` | string | the path of the report file, empty when it was not written |
| `summary` | object | the summary of the run (the same structure as in `analyze`) |
| `warnings` | array of strings | the warnings |
| `errors` | array of strings | the errors |

With `--clear` the entries are deleted; the command then reports
`warnings: ["the investigation history was cleared"]`.

---

## 6. `deps` - the optional external tools

Shows whether the optional tools are available.

```
meowsec deps [--output <file>]
```

| Field | Type | Meaning |
| --- | --- | --- |
| `dependencies` | array | one object per tool: `name`, `available`, `path`, `version`, `purpose`, `message` |
| `warnings` | array of strings | the warnings |

A tool that is not installed is reported with `available: false` and a
`message` that names the fallback. This is an honest report, not an error:
the exit code is 0.

The reported dependencies are: `exiftool` (external process, optional),
`libmagic` (linked), `yara` (external process, optional), `libarchive`
(linked, optional), `qpdf` (helper process, optional) and `sqlite` (linked).
The `dependencies` array of the `analyze` and `batch` reports uses the same
list.

---

## 7. `version` - the version document

```
meowsec version
```

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | object | `name`, `version`, `tagline`, `description`, `compiler` |
| `generated_at` | string | the time of the call, ISO 8601 UTC |
| `features` | array of strings | the compiled features, e.g. `file-analysis`, `sha256-md5-hashing`, `yara-pattern-detection`, `batch-scanning`, `json-reporting`, `sqlite-history` |

---

## 8. `manifest <file>` - the evidence manifest

Creates the manifest of a file. The manifest describes the evidence without
touching it.

```
meowsec manifest <file> [--actor <name>] [--operation <text>] [--outcome <text>]
                        [--output <file>] [--ledger <file>] [--history-db <file>]
```

| Field | Type | Meaning |
| --- | --- | --- |
| `manifest_type` | string | the type of the document, `meowsec-evidence-manifest` |
| `manifest_version` | string | the version of the manifest format, `1.0` |
| `registration` | object | `evidence_id`, `registered_utc`, `actor`, `tool` |
| `evidence` | object | `original_path`, `filename`, `size_bytes`, `file_system`, `hashes`, `type`, `attributes` (an array of names), `alternate_data_streams` |

The `type` of the manifest uses **different field names** than the `type` of
the analysis report: `mime_type` instead of `mime`, `identified` (a boolean)
instead of `confidence`, and `source` is `magic` there. A GUI that reads
both documents needs two small readers.
| `timeline` | object | `file_system`, `timestamps_are_utc`, `entries`, `notes` |
| `errors` | array of strings | the errors |
| `warnings` | array of strings | the warnings |
| `disclaimer` | array of strings | the legal notes |

With `--ledger` the registration is also appended to the chain of custody.
If the chain is broken, the event is **not** written and the exit code is 6.

---

## 9. `custody <ledger>` - append an event

Appends an event to the chain of custody.

```
meowsec custody <ledger> --event <type> [--evidence <id>]... [--actor <name>]
                         [--operation <text>] [--outcome <text>] [--note <text>]
```

Required: the path of the ledger and `--event`.

The document contains the envelope plus `event`:

| Field | Type | Meaning |
| --- | --- | --- |
| `event.schema_version` | string | the version of the event format |
| `event.event_type` | string | the type of the **document**: always `meowsec-custody-event` |
| `event.sequence` | number | the position in the chain, starting at 1 |
| `event.event_id` | string | the unique identifier of the event |
| `event.event_utc` | string | the time of the event |
| `event.event_category` | string | the type of the **event**, the value that was passed with `--event` (`registration`, `checkpoint`, `analysis`, `transfer`, ...) |
| `event.actor` | string | who acted |
| `event.operation` | string | what was done |
| `event.outcome` | string | the result |
| `event.note` | string | the free text note |
| `event.previous_hash` | string | the hash of the previous event |
| `event.event_hash` | string | the hash of this event |
| `event.evidence_ids` | array of strings | the identifiers of the evidence |

A broken chain is never extended: the event is not written and the exit code
is 6.

---

## 10. `custody-verify <ledger>` - verify the chain

```
meowsec custody-verify <ledger> [--expect-hash <hash>]
```

| Field | Type | Meaning |
| --- | --- | --- |
| `custody_chain.ledger` | string | the ledger that was checked |
| `custody_chain.valid` | boolean | `true` when the chain is intact |
| `custody_chain.status` | string | `ok`, `empty`, `missing`, `unreadable`, `malformed`, `partial-write`, `sequence-gap`, `duplicate-sequence`, `duplicate-event-id`, `broken-link`, `hash-mismatch` or `invalid-genesis` |
| `custody_chain.message` | string | the reason |
| `custody_chain.event_count` | number | the number of events |
| `custody_chain.head_sequence` | number | the sequence of the head |
| `custody_chain.head_hash` | string | the hash of the head |
| `custody_chain.problems` | array of strings | the problems that were found |
| `notes` | array of strings | the notes |

An empty ledger is not an error: the status is `empty` and the exit code is 0.

---

## 11. `verify --manifest <file>` - verify the evidence

```
meowsec verify --manifest <file> [--evidence <path>] [--ledger <file>]
                [--expect-hash <hash>] [--history-db <file>]
```

Required: `--manifest`. Optional: `--evidence` (the path of the evidence when
it moved), `--ledger` (the chain to check as well), `--expect-hash` (the
checkpoint).

| Field | Type | Meaning |
| --- | --- | --- |
| `document_type` | string | `meowsec-verification` |
| `manifest.path` | string | the manifest that was read |
| `manifest.valid` | boolean | `true` when the manifest itself is well formed |
| `manifest.error` | string | the reason when it is not |
| `evidence.evidence_id` | string | the identifier from the manifest |
| `evidence.recorded_path` | string | the path recorded in the manifest |
| `evidence.checked_path` | string | the path that was actually checked |
| `checks` | array | one object per check: `id`, `status` (`passed` or `failed`), `detail` (the text) |
| `custody_chain` | object or `null` | the state of the chain when a ledger was given, otherwise `null` |
| `notes` | array of strings | the notes |
| `status` | string | `verified`, `missing`, `unreadable`, `incomplete`, `changed`, `invalid-manifest`, `invalid-custody-chain` |

Without `--expect-hash` and without a ledger the checkpoint comes from the
history database, when it knows the chain. Without any checkpoint the chain
is checked for internal consistency only.

---

## 12. `timeline <file>` - the MACB timeline

```
meowsec timeline <file>
```

| Field | Type | Meaning |
| --- | --- | --- |
| `timeline.file_system` | string | `NTFS`, `FAT32`, ... |
| `timeline.timestamps_are_utc` | boolean | whether the timestamps are UTC |
| `timeline.entries` | array | one object per timestamp, see below |
| `timeline.notes` | array of strings | the notes |
| `disclaimer` | array of strings | the legal notes |

The names follow the MACB notation, the meaning follows Windows: there is no
POSIX inode change time, the `ctime` of the timeline is the change time of the
file record (the MFT entry on NTFS).

An entry of the timeline:

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `mtime`, `atime`, `ctime` or `btime` |
| `label` | string | the readable name, e.g. `Last write time` |
| `available` | boolean | `false` when the value could not be read |
| `utc` | string or `null` | the time in UTC, ISO 8601 |
| `local_time` | string or `null` | the local time |
| `utc_offset` | string | the offset of the local time, e.g. `+00:00` |
| `timezone` | string | the name of the time zone |
| `source` | string | the Windows API that produced the value |
| `semantics` | string | what the value means on this system |
| `confidence` | string | `high`, `medium` or `low` |
| `note` | string | a note about the reliability of the value |

The same structure is used in the `timeline` of the manifest document.

---

## 13. `strings <file>` - the readable text of a file

Extracts the readable text of one file and prints the document
`meowsec-strings`. The file is only read.

```
meowsec strings <file> [options]
```

| Field | Type | Meaning |
| --- | --- | --- |
| `document_type` | string | `"meowsec-strings"` |
| `schema_version` | string | `"1.0"` - a new document family, the analysis report stays at 1.1 |
| `target` | object | `{"path", "size_bytes", "sha256"}` |
| `options` | object | `{"min_length", "max_strings", "max_string_bytes", "max_file_bytes"}` |
| `engine` | object | `{"name": "strings", "version": "0.1.0"}` |
| `status` | string | `ok`, `partial`, `size-limit-exceeded` or `failed` |
| `strings[]` | array | `{"offset", "byte_length", "char_length", "encoding", "text", "truncated"}` |
| `encoding_counts` | object | `{"ascii", "utf-8", "utf-16le", "utf-16be"}` |
| `truncated` | boolean | `true` when a list or a single string was cut |
| `summary` | object | `{"total_strings", "truncated_strings", "skipped_candidates", "bytes_scanned", "output_bytes"}` |
| `limits` | object | the limits that were in force |

The JSON document schema and limits are described in
[`API_CONTRACT.md`](API_CONTRACT.md) §9.

## 14. `entropy <file>` - the entropy of a file

Measures the Shannon entropy of one file and prints the document
`meowsec-entropy`. The file is only read.

```
meowsec entropy <file> [options]
```

| Field | Type | Meaning |
| --- | --- | --- |
| `document_type` | string | `"meowsec-entropy"` |
| `schema_version` | string | `"1.0"` - a new document family |
| `target` | object | `{"path", "size_bytes", "sha256"}` |
| `options` | object | `{"block_size", "max_blocks", "max_file_bytes"}` |
| `engine` | object | `{"name": "entropy", "version": "0.1.0"}` |
| `status` | string | `ok`, `partial`, `size-limit-exceeded` or `failed` |
| `whole_file` | object | `{"entropy", "size_bytes"}` - the entropy of the whole file in bits per byte |
| `blocks[]` | array | `{"offset", "size_bytes", "entropy"}` |
| `summary` | object | `{"min", "max", "mean", "stddev", "histogram[]", "total_blocks"}` - over **all** the blocks of the file |
| `sampled` | boolean | `true` when only a sample of the blocks is reported |
| `limits` | object | the limits that were in force |

**A high entropy does not prove an encryption and a low entropy does not prove
that a file is safe.** The entropy is an indicator that needs a human
verification.

## 15. `pe <file>` - the structure of a PE file

Reads one PE file and prints the document `meowsec-pe`. The file is only
read: it is never loaded, never started and never modified.

```
meowsec pe <file> [options]
```

| Field | Type | Meaning |
| --- | --- | --- |
| `document_type` | string | `"meowsec-pe"` |
| `schema_version` | string | `"1.0"` - a new document family, the analysis report stays at 1.1 |
| `target` | object | `{"path", "size_bytes", "sha256"}` |
| `options` | object | `{"max_imports", "max_exports", "max_resources", "max_file_bytes"}` |
| `engine` | object | `{"name": "pe-parse", "version": "2.1.1"}` |
| `status` | string | `ok`, `partial`, `unsupported`, `malformed`, `size-limit-exceeded`, `tool-unavailable` or `failed` |
| `dos_header` | object | `{"e_magic", "e_lfanew"}` |
| `coff_header` | object | `{"machine", "machine_name", "number_of_sections", "time_date_stamp", "time_date_stamp_utc", "characteristics", "characteristics_flags[]", "size_of_optional_header"}` |
| `optional_header` | object | `{"magic", "format", "linker_version", "size_of_code", ..., "image_base", "image_base_hex", "section_alignment", "file_alignment", "size_of_image", "size_of_headers", "checksum", "subsystem", "subsystem_name", "dll_characteristics", "dll_characteristics_flags[]", "number_of_rva_and_sizes"}` |
| `entry_point` | object | `{"rva", "va", "section", "in_executable_section"}` |
| `sections` | object | `{"count", "total_count", "truncated", "entries[]"}` - every entry: `{"name", "virtual_address", "virtual_size", "raw_offset", "raw_size", "characteristics", "flags[]", "raw_range_within_file"}` |
| `data_directories[]` | array | `{"index", "name", "virtual_address", "size", "mapped"}` - the 16 directories of the format |
| `security_directory` | object | `{"present", "file_offset", "size", "within_file"}` |
| `tls_directory` | object | `{"present", ..., "callback_count", "callbacks_truncated", "callbacks[]"}` |
| `imports` | object | `{"dll_count", "function_count", "total_function_count", "truncated", "dlls[]"}` |
| `exports` | object | `{"count", "total_count", "truncated", "module_name", "entries[]"}` |
| `resources` | object | `{"count", "total_count", "truncated", "entries[]"}` |
| `debug_directory[]` | array | `{"type", "type_name", "time_date_stamp", "size_of_data", "pointer_to_raw_data", "within_file"}` |
| `rich_header` | object | `{"present", "valid", "entries[]"}` |
| `anomalies[]` | array | `{"code", "message", ...}` - the observations of the validation |
| `warnings[]`, `errors[]` | array | plain strings |

The exit code is `0` when a document was produced - also when the file is not
a PE image (`unsupported`) or when it is damaged (`malformed`). The status of
the document says what happened; the exit code does not express the
completeness.

The JSON document schema and status rules are described in
[`API_CONTRACT.md`](API_CONTRACT.md) §10.

## 15.1 `carve <file>` - bounded native file carving (phase M15)

Scans one evidence file in bounded streaming windows for embedded files
(JPEG, PNG, PDF, ZIP, GIF, BMP) and prints the document `meowsec-carving`
(schema `1.0`). Default mode is **scan-only** (writes nothing).

```
meowsec carve <file> [options]
```

Options specific to `carve`:

| Option | Default | Meaning |
| --- | --- | --- |
| `--formats <csv>` | all 6 | Subset of `jpeg,png,pdf,zip,gif,bmp` (case-insensitive) |
| `--max-candidates <n>` | `1000` | Maximum candidates reported (`1..100000`) |
| `--max-candidate-bytes <n>` | `104857600` (100 MiB) | Maximum size per individual candidate |
| `--max-export-bytes <n>` | `536870912` (512 MiB) | Maximum total exported bytes per invocation |
| `--max-file-bytes <n>` | `1073741824` (1 GiB) | Maximum input bytes scanned (`0` = unlimited) |
| `--export <id\|all>` | off | Export specific candidate ID (repeatable, e.g. `CARVE-0001`) or `all`; requires `--output-dir` |
| `--export-all` | off | Export all valid non-overlapping candidates; requires `--output-dir` |
| `--output-dir <dir>` | none | Explicit destination directory for exports (required with `--export`/`--export-all`; rejected without them). Existing files are never overwritten (`CREATE_NEW`). |

Exit codes: `0` scan/export completed without export I/O or collision errors
(check JSON `status`), `2` invalid usage (including export without
`--output-dir`), `3` missing/unreadable target, `4` partial success (collision
`already-exists`, unknown export ID, or per-candidate write error), `5` output
directory cannot be created / is not a directory or `-o` failed.

Full JSON schema, statuses, and safety boundaries are documented in
[`API_CONTRACT.md`](API_CONTRACT.md) §11 and [`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md).

## 16. `help` / `--help` / `-h` / `/?`

Prints the help text on stdout. This is the only output that is not JSON.

---

## 17. The examples with the real output

### 17.1 A file that could be read

```powershell
> meowsec analyze photo.jpg --compact
```

```json
{"schema_version":"1.1","tool":{"name":"MeowSec","version":"0.1.0","tagline":"Investigating suspicious files, one meow at a time."},"generated_at":"2026-11-25T10:58:23Z","command":{"name":"analyze","arguments":["photo.jpg","--compact"]},"target":{"path":"C:\\Cases\\photo.jpg","type":"file"},"dependencies":[{"name":"exiftool","available":false,"path":"","version":"","purpose":"Metadata extraction (EXIF, XMP, document properties)","message":"ExifTool was not found in PATH. ..."}],"warnings":[],"errors":[],"results":[{"path":"C:\\Cases\\photo.jpg","name":"photo.jpg","extension":".jpg","size_bytes":15360,"type":{"id":"jpeg","description":"JPEG image data","mime":"image/jpeg","source":"libmagic","confidence":"high"},"hashes":{"sha256":"...","md5":"...","computed":true},"metadata":{"provider":"builtin","extracted":true,"fields":{},"notes":[]},"findings":[],"verdict":"not-suspicious","status":"ok","duration_ms":3}],"summary":{"files_analyzed":1,"files_failed":0,"files_partial":0,"total_bytes":15360,"findings_total":0,"verdict":"not-suspicious"},"disclaimer":{"statement":"..."}}
```

### 17.2 A file that does not exist

```powershell
> meowsec analyze C:\Cases\missing.bin --compact
> echo $LASTEXITCODE
3
```

stderr: `meowsec: the file 'C:\Cases\missing.bin' does not exist`
stdout: empty. The GUI must not try to parse stdout here.

### 17.3 A wrong option

```powershell
> meowsec analyze --nonsense
> echo $LASTEXITCODE
2
```

stderr: `meowsec: unknown option '--nonsense'. Run 'meowsec --help' for the list of options.`

### 17.4 A verification that found a difference

```powershell
> meowsec verify --manifest manifest.json --evidence tampered.bin --compact
> echo $LASTEXITCODE
6
```

stdout: a valid report with `status: "changed"` and the `checks` array that
names the failed check. Exit code 6 is a **result of the verification**, not
an error of the program.

---

## 18. Known limitations of the command line

* There is no `--` separator: a file whose name starts with a dash cannot be
  addressed.
* There is no `--json` or `--format` switch: the output is always JSON.
* There is no stdin input.
* The `format_extraction` result of the PDF engine is limited to 4 MiB, the
  PDF file itself to 64 MiB; the archive engine stops at 1000 entries and
  reports `entries_truncated`.
* The archive engine runs inside the backend process and has no time limit of
  its own. A maliciously crafted archive can therefore slow the scan down.
* The PE engine reads the whole file into the memory, because the parser
  library works on a buffer. The limit is `--max-file-bytes` (64 MiB by
  default). The engine has no time limit of its own: a file with a huge
  import table needs time.
* The batch report has no aggregate size limit; use `--max-files`.
* The exit code 0 of a `batch` scan does **not** mean that every file was
  read completely: a file that could only be read partially is counted in
  `summary.files_partial` and carries the status `partial` in its entry.
  Read `summary.files_partial` and the status of every entry (see
  [`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) §4).
* The exit code 6 covers every kind of discrepancy of the verification; the
  `status` field of the report says which one it was.
