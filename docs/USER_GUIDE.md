# MeowSec - user guide

This guide takes an examiner through the tasks that MeowSec performs. Every
command in it was executed against the released package
(`dist\MeowSec-Release\meowsec.exe`, version 0.1.0) on Windows 11, and the
output that is shown is the real output.

The examples use harmless files: a text file, an image, a ZIP archive and a
PDF document that contain nothing but demonstration text.

Related documents:

* [`CLI_REFERENCE.md`](CLI_REFERENCE.md) - every command, option and field
* [`INSTALLATION.md`](INSTALLATION.md) - where the program comes from and how it is deployed
* [`DEMONSTRATION_GUIDE.md`](DEMONSTRATION_GUIDE.md) - complete 12-step investigation walkthrough
* [`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) - what the tool cannot do

---

## 1. Obtain and unpack the portable release

MeowSec is delivered as a **folder**. There is no installer and nothing is
written into the registry.

1. Copy the folder `MeowSec-Release` to a location of your choice, for
   example `C:\Tools\MeowSec-Release`.
2. Do not rename the files inside it and do not move the DLLs into a
   subfolder - see [`INSTALLATION.md`](INSTALLATION.md) §3.
3. Open a command prompt in that folder. Every example below is written
   relative to it, so that `meowsec.exe` is found without a path.

```powershell
cd C:\Tools\MeowSec-Release
dir
```

The folder contains the backend (`meowsec.exe`), the helper process of the
PDF engine (`meowsec_pdf_helper.exe`), the runtime libraries, the
`resources` folder, the `LICENSES` folder, `DEPENDENCIES.txt`,
`RELEASE_NOTES.txt`, `README.txt` and `MANIFEST.sha256`.

---

## 2. Verify the release manifest

`MANIFEST.sha256` contains one line per file of the package (the manifest
itself is excluded). Each line is the SHA-256 of the file and its path
relative to the folder of the manifest.

```powershell
Get-Content MANIFEST.sha256 | ForEach-Object {
    $parts = $_ -split '  ', 2
    $actual = (Get-FileHash -LiteralPath $parts[1] -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -eq $parts[0]) { "OK   $($parts[1])" }
    else                        { "BAD  $($parts[1])" }
}
```

Every line must print `OK`. A line that prints `BAD` means that the file was
changed after the package was built: treat the installation as damaged and
do not analyse anything with it (re-extract or rebuild the portable package;
see [`INSTALLATION.md`](INSTALLATION.md)).

---

## 3. Launch MeowSec

```powershell
meowsec.exe --help
meowsec.exe version
```

`version` prints the version, the compiler and the list of the compiled
features:

```json
{
  "schema_version": "1.0",
  "tool": {
    "name": "MeowSec",
    "version": "0.1.0",
    "tagline": "Investigating suspicious files, one meow at a time.",
    "description": "Digital Forensics & File Analysis",
    "compiler": "MSVC 19.4.4 / __cplusplus=202400 (/std:c++latest, C++23 features)"
  },
  "generated_at": "2026-11-25T10:58:18Z",
  "features": ["file-analysis", "file-type-detection", "..."]
}
```

(The list of the features is abbreviated here; the real document names all
twelve of them.)

To see which optional engines this installation can use:

```powershell
meowsec.exe deps
```

The `dependencies` array names every engine with its state. An engine that
is not installed is reported with `"available": false` and a message that
names the fallback - that is an honest report, not an error, and the exit
code stays 0.

---

## 4. Analyse an individual file

```powershell
meowsec.exe analyze "C:\Cases\2026-014\notes.txt"
```

The report is printed on stdout. The interesting part is `results[0]`, the
entry of the analysed file:

```json
{
  "results": [
    {
      "path": "C:\\Cases\\2026-014\\notes.txt",
      "name": "notes.txt",
      "extension": ".txt",
      "size_bytes": 54,
      "type": { "id": "text", "description": "ASCII text", "mime": "text/plain",
                "source": "libmagic", "confidence": "high" },
      "hashes": { "sha256": "46905891...", "md5": "aec98823...", "computed": true },
      "findings": [],
      "verdict": "not-suspicious",
      "status": "ok",
      "status_message": "",
      "duration_ms": 13
    }
  ]
}
```

Useful variations:

| Command | What it does |
| --- | --- |
| `analyze <file> --compact` | one line instead of an indented document |
| `analyze <file> --output "C:\Cases\2026-014\notes.json"` | the same document is written to a file (always pretty printed) |
| `analyze <file> --owner` | resolves the owner account of the file (slower) |
| `analyze <file> --no-metadata` | skips the metadata extraction |

**The exit code of `analyze` is 0 when the analysis ran.** It does not say
anything about the content of the file.

---

## 5. Analyse a folder

```powershell
meowsec.exe batch "C:\Cases\2026-014" --max-files 500
```

During the scan, one progress line per file goes to **stderr**:

```
meowsec: analysing C:\Cases\2026-014\bundle.zip (1/5)
meowsec: analysing C:\Cases\2026-014\document.pdf (2/5)
```

The report adds a `summary` and the list of the duplicate groups:

```json
{
  "summary": {
    "files_analyzed": 5, "files_failed": 0, "files_partial": 0,
    "total_bytes": 589, "findings_total": 4,
    "findings_by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 3},
    "suspicious_files": 1, "verdict": "suspicious"
  },
  "truncated": false,
  "directories_visited": 1
}
```

Options that are useful for a large folder:

| Option | Meaning |
| --- | --- |
| `--max-files <n>` | stop after `n` files; the report sets `truncated: true` |
| `--no-recursive` | do not descend into subdirectories |
| `--skip-hidden` | skip hidden files and directories |
| `--follow-symlinks` | follow symbolic links (off by default) |
| `--no-hashes` | skip the hashing step (the hash fields stay empty) |
| `--no-detection` | skip the detection rules |
| `--quiet` | suppress the progress lines on stderr |

---

## 6. Read the hashes and the identification

The identification of a file is the result of **two** engines: the native
file type engine (libmagic) and the built-in signature table. The report
names the engine that decided:

| `type.source` | Meaning |
| --- | --- |
| `libmagic` | the native engine identified the content |
| `magic` | the built-in signature table identified the content (the fallback) |

The other fields of `type`:

| Field | Meaning |
| --- | --- |
| `id` | the identifier of the type in the vocabulary of MeowSec, e.g. `png`, `pdf`, `zip`, `pe` |
| `description` | the readable name |
| `mime` | the media type |
| `confidence` | `high` when an engine identified the file |
| `magic_hex` | the first bytes of the file, in hexadecimal - the signature |

The digests are in `hashes`:

```json
"hashes": { "sha256": "46905891...", "md5": "aec98823...", "computed": true }
```

SHA-256 is the digest to compare and to record; MD5 is there for cases in
which an older system produces it. Both are computed by the Windows
cryptography provider in one streaming pass over the file.

When the name and the content disagree, `extension_mismatch` explains it:

```json
"extension_mismatch": {
  "mismatched": true, "declared_extension": ".jpg",
  "declared_type": "JPEG image data", "detected_type_id": "png",
  "detected_type": "PNG image data",
  "explanation": "the file name claims a .jpg extension, the content is a PNG image"
}
```

Such a file produces the finding `MS-EXT-001` with the severity `high`. This
is an **indicator**, not a verdict.

---

## 7. Read the YARA results

Every match is an entry of `findings`:

```json
{
  "rule_id": "YARA-MeowSec_Demo_Text_Marker",
  "rule_name": "MeowSec_Demo_Text_Marker",
  "severity": "info",
  "category": "demo",
  "description": "File contains the MeowSec test marker",
  "evidence": "MEOWSEC_TEST_MARKER",
  "rationale": "...",
  "source": "yara"
}
```

| `source` | Meaning |
| --- | --- |
| `yara` | the native YARA engine (libyara) matched the rule |
| `mini-yara` | the built-in fallback engine matched the rule (a reduced rule language) |
| `builtin-rules` | one of the eleven heuristic rules of MeowSec matched |

The rules that were used are in `resources\yara_rules` next to the
executable. A deployment without that folder loads no YARA rules and says
so in the report.

**No match does not mean that a file is safe.** The rule set that was
loaded may simply not cover the case. See
[`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) §6.

---

## 8. Read the metadata of an archive

For a file that an optional engine handles, the report carries the key
`format_extraction` (schema 1.1).

```powershell
meowsec.exe analyze "C:\Cases\2026-014\bundle.zip" --compact
```

```json
"format_extraction": {
  "status": "ok",
  "engine": "libarchive",
  "engine_version": "3.8.5",
  "result": {
    "archive_format": "ZIP 2.0 (deflation)",
    "compression_filter": "none",
    "entry_count": 2,
    "reported_entry_count": 2,
    "entries_truncated": false,
    "entries": [
      { "path": "notes.txt", "size_bytes": 23, "file_type": "regular",
        "mode": 33204, "modified_utc": "2026-11-25T10:58:16Z", "encrypted": false,
        "flags": { "traversal_path": false, "absolute_path": false,
                   "hidden_name": false, "unusual_path": false, "name_sanitized": false },
        "unusual_reasons": [] },
      { "path": "sub/readme.md", "size_bytes": 18, "file_type": "regular",
        "mode": 33204, "modified_utc": "2026-11-25T10:58:16Z", "encrypted": false,
        "flags": { "traversal_path": false, "absolute_path": false,
                   "hidden_name": false, "unusual_path": false, "name_sanitized": false },
        "unusual_reasons": [] }
    ]
  },
  "errors": [],
  "notes": []
}
```

What to look at:

* `flags.traversal_path` and `flags.absolute_path` - the entry name tries to
  escape the archive (`../`) or names an absolute path. Such an archive is a
  common carrier of path confusion; MeowSec **reports** it and never
  extracts it.
* `encrypted` - the content of the entry is encrypted and was not read.
* `mode` - the unix mode of the entry, in the octal form of the archive.
* `entries_truncated` and `reported_entry_count` - the archive has more
  entries than were listed (the limit is 1000). The listing is then
  incomplete and the status is `partial`.

The status values of `format_extraction` are explained in
[`API_CONTRACT.md`](API_CONTRACT.md) §3.2.

---

## 9. Read the metadata of a PDF document

```powershell
meowsec.exe analyze "C:\Cases\2026-014\document.pdf" --compact
```

```json
"format_extraction": {
  "status": "ok",
  "engine": "qpdf",
  "engine_version": "12.3.2",
  "result": {
    "pdf_version": "1.7",
    "page_count": 1,
    "encrypted": false,
    "linearized": false,
    "document_information": {}
  },
  "errors": [],
  "notes": []
}
```

The document information is what the document states - it is written by
whoever produced the file and proves nothing about the origin.

**Read the notes.** A damaged document can still carry the status `ok`,
because the PDF parser was able to rebuild it. In that case the notes carry
the warnings of the parser, for example:

```json
"notes": [
  "the PDF parser reported: evidence: file is damaged",
  "the PDF parser reported: evidence: can't find startxref",
  "the PDF parser reported: evidence: Attempting to reconstruct cross-reference table"
]
```

`ok` means "the inspection completed according to the helper", not "the
document is structurally perfect". See
[`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) §3.

---

## 10. Create and verify an evidence manifest

A manifest records the state of a file without touching it: the path as it
was registered, the size, both digests, the identified type, the attributes
and the MACB timeline.

```powershell
meowsec.exe manifest "C:\Cases\2026-014\bundle.zip" `
                 --actor "examiner" `
                 --operation "registered the evidence" `
                 --output "C:\Cases\2026-014\bundle.manifest.json"
```

```json
{
  "registration": {
    "evidence_id": "EV-20261125T105905Z-f7a3c39467318f6d",
    "registered_utc": "2026-11-25T10:59:05.260Z",
    "actor": "examiner"
  },
  "evidence": {
    "original_path": "C:\\Cases\\2026-014\\bundle.zip",
    "filename": "bundle.zip",
    "size_bytes": 263,
    "hashes": { "sha256": "46905891...", "md5": "aec98823...", "computed": true },
    "type": { "id": "zip", "mime_type": "application/zip", "source": "magic", "identified": true }
  }
}
```

Note that the manifest uses **different field names** than the analysis
report for the type (`mime_type` instead of `mime`, `identified` instead of
`confidence`). A program that reads both documents needs two readers.

Verify the evidence against the manifest later:

```powershell
meowsec.exe verify --manifest "C:\Cases\2026-014\bundle.manifest.json"
```

```json
{
  "manifest": { "valid": true },
  "checks": [
    { "id": "manifest", "status": "passed", "detail": "..." },
    { "id": "existence", "status": "passed", "detail": "..." },
    { "id": "size", "status": "passed", "detail": "..." },
    { "id": "sha256", "status": "passed", "detail": "..." },
    { "id": "md5", "status": "passed", "detail": "..." }
  ],
  "status": "verified"
}
```

When the file changed, the status is `changed`, the check that failed is
named in `checks`, and the exit code is **6**. Exit code 6 is the result of
the verification, not a program error.

If the file was moved after the registration, tell the verifier where it is
now:

```powershell
meowsec.exe verify --manifest "C:\Cases\2026-014\bundle.manifest.json" `
                   --evidence "C:\Working\bundle.zip"
```

---

## 11. Create custody checkpoints

The chain of custody is an append-only text file with one event per line.
Every event carries the hash of the previous one.

```powershell
meowsec.exe custody "C:\Cases\2026-014\custody.jsonl" `
                  --event registered `
                  --actor "examiner" `
                  --operation "registered the evidence" `
                  --output "C:\Cases\2026-014\custody-event.json"
```

```json
{
  "event": {
    "event_type": "meowsec-custody-event",
    "event_category": "registered",
    "sequence": 1,
    "event_id": "...",
    "event_utc": "2026-11-25T10:59:12Z",
    "actor": "examiner",
    "operation": "registered the evidence",
    "previous_hash": "",
    "event_hash": "bd044fc319347907...",
    "evidence_ids": []
  }
}
```

`event_type` is the type of the **document**; `event_category` is the type
of the **event** - the value that was passed with `--event`.

A broken chain is never extended: the event is not written and the exit code
is 6.

---

## 12. Verify the integrity of the evidence

```powershell
meowsec.exe custody-verify "C:\Cases\2026-014\custody.jsonl"
```

```json
{
  "custody_chain": {
    "ledger": "C:\\Cases\\2026-014\\custody.jsonl",
    "valid": true,
    "status": "ok",
    "message": "",
    "event_count": 1,
    "head_sequence": 1,
    "head_hash": "bd044fc319347907...",
    "problems": []
  }
}
```

The status is one of `ok`, `empty`, `missing`, `unreadable`, `malformed`,
`partial-write`, `sequence-gap`, `duplicate-sequence`,
`duplicate-event-id`, `broken-link`, `hash-mismatch` or `invalid-genesis`.

To check the chain against a checkpoint that was taken earlier, compare the
head with the hash that was recorded at that moment:

```powershell
meowsec.exe custody-verify "C:\Cases\2026-014\custody.jsonl" `
                          --expect-hash "bd044fc319347907..."
```

The chain is a **hash chain, not a signature**: it detects changes relative
to a trusted checkpoint. It does not prove who wrote an event, and it does
not protect against an attacker who can rewrite the whole file. See
[`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md).

---

## 13. Inspect the timeline

```powershell
meowsec.exe timeline "C:\Cases\2026-014\bundle.zip"
```

```json
{
  "timeline": {
    "file_system": "NTFS",
    "timestamps_are_utc": true,
    "entries": [
      { "kind": "mtime", "label": "Last write time", "available": true,
        "utc": "2026-11-25T10:58:17.867Z", "local_time": "2026-11-25T11:58:17.867+01:00",
        "timezone": "...", "source": "GetFileTimeEx",
        "semantics": "the time of the last write of the content", "confidence": "high", "note": "" },
      { "kind": "atime", "label": "Last access time", "available": true,
        "utc": "2026-11-25T10:59:05.355Z", "confidence": "medium",
        "note": "the access time can be updated lazily by the system" },
      { "kind": "ctime", "label": "Change time", "available": true,
        "utc": "2026-11-25T10:58:17.867Z", "confidence": "medium",
        "note": "on NTFS this is the change time of the file record, not an inode change time" },
      { "kind": "btime", "label": "Creation time", "available": true,
        "utc": "2026-11-25T10:58:17.867Z", "confidence": "medium",
        "note": "the creation time on the volume; it can be changed" }
    ],
    "notes": []
  }
}
```

The names follow the MACB notation; the **meanings follow Windows**. Every
entry carries the API that produced it, the semantics on this system, the
confidence and a note about the reliability (the list above is abbreviated -
the real document carries the remaining fields of an entry as well). A
timestamp that could not be read is reported as `"available": false` with
`"utc": null` - it is never invented, and the dates are never assumed to be
UTC.

---

## 14. Read the strings of a file

```powershell
meowsec.exe strings C:\Cases\2026-014\sample.bin
```

The command reports the readable text of the file. Every entry carries the
byte offset of the text in the file, its length, its encoding and the text
itself:

```json
{
  "document_type": "meowsec-strings",
  "schema_version": "1.0",
  "status": "ok",
  "strings": [
    {"offset": 0, "byte_length": 15, "char_length": 15, "encoding": "ascii",
     "text": "MeowSec strings", "truncated": false}
  ],
  "encoding_counts": {"ascii": 2, "utf-8": 0, "utf-16le": 0, "utf-16be": 0},
  "truncated": false
}
```

| Option | Meaning |
| --- | --- |
| `--min-length 6` | only report the strings of at least six characters (default 4) |
| `--max-strings 500` | report at most 500 strings (default 10000) |
| `--max-string-bytes 1024` | cut the text of a string at 1024 bytes (default 4096) |
| `--max-file-bytes 1048576` | read at most the first megabyte of the file (default 1 GiB, 0 = unlimited) |

The text of a region is cut when the region is longer than
`--max-string-bytes`; the entry then has `"truncated": true` and its
`byte_length` still describes the whole region.

**A string is a string.** MeowSec does not decide whether the text is a URL,
an IP address, a registry path, a command line or a password - it reports
what it found and where. You decide what it means.

The encoding of a region is decided by the structural markers of the
encodings; the JSON schema and limits are described in
[`API_CONTRACT.md`](API_CONTRACT.md) §9.

---

## 15. Measure the entropy of a file

```powershell
meowsec.exe entropy C:\Cases\2026-014\sample.bin
```

The command measures how hard the bytes of the file are to predict:

```json
{
  "document_type": "meowsec-entropy",
  "schema_version": "1.0",
  "status": "ok",
  "whole_file": {"entropy": 4.0289, "size_bytes": 33},
  "blocks": [{"offset": 0, "size_bytes": 33, "entropy": 4.0289}],
  "summary": {"min": 4.0289, "max": 4.0289, "mean": 4.0289, "stddev": 0.0,
              "total_blocks": 1},
  "sampled": false
}
```

The entropy is in bits per byte: `0.0` is a file of identical bytes, `8.0` is
a file in which every byte value occurs equally often. The blocks are the
parts of the file of `--block-size` bytes; the last block is the remainder
and is reported as well.

| Option | Meaning |
| --- | --- |
| `--block-size 1024` | the size of a block in bytes (default 4096, a power of two) |
| `--max-blocks 100` | report at most 100 blocks (default 4096) |
| `--max-file-bytes 1048576` | read at most the first megabyte of the file |

When the file has more blocks than `--max-blocks`, only a sample is reported,
`sampled` is `true` and the status is `partial` - but the summary still
describes **all** the blocks of the file.

**A high entropy does not prove an encryption.** Compressed data, images,
archives and databases all have a high entropy, and a packed executable has
one as well. The entropy tells you where to look, not what you found.

---

## 16. Inspect the structure of a PE file

```powershell
meowsec.exe pe C:\Cases6-014\setup.exe
```

The command reads one PE file (a `.exe`, a `.dll`, a `.sys`) and reports its
structure. The file is only read: it is never loaded, never started and
never modified.

```json
{
  "document_type": "meowsec-pe",
  "schema_version": "1.0",
  "status": "ok",
  "coff_header": {"machine": "0x8664", "machine_name": "x64", "number_of_sections": 6,
                  "time_date_stamp_utc": "2026-11-22T21:08:37Z"},
  "optional_header": {"format": "PE32+", "subsystem": 3, "subsystem_name": "WINDOWS_CUI"},
  "entry_point": {"rva": 38492, "section": ".text", "in_executable_section": true},
  "sections": {"count": 6, "total_count": 6, "entries": [{"name": ".text", "raw_offset": 1024,
                                        "raw_size": 40960, "raw_range_within_file": true}]},
  "imports": {"dll_count": 11, "function_count": 3, "total_function_count": 3},
  "exports": {"count": 0},
  "resources": {"count": 1, "entries": [{"type_name": "RT_MANIFEST"}]},
  "anomalies": []
}
```

| Option | Meaning |
| --- | --- |
| `--max-imports 1000` | report at most 1000 imported functions (default 4096) |
| `--max-exports 1000` | report at most 1000 exported functions (default 4096) |
| `--max-resources 100` | report at most 100 resources (default 1024) |
| `--max-file-bytes 67108864` | analyse at most this many bytes (default 64 MiB) |

The most useful fields for an investigation are:

* `coff_header.time_date_stamp_utc` - the build time **as it is written in
  the file**. It is a value that anybody can write; it is not a proof.
* `sections[]` - which parts of the image carry code (`CODE`,
  `MEM_EXECUTE`), which carry data and which are writable. A writable and
  executable section is worth a look.
* `imports.dlls[]` - the libraries and the functions the loader has to
  resolve. The names are written in upper case by the parser.
* `tls_directory.callbacks[]` - the functions that run before the entry
  point. They are used by the legitimate runtime libraries, but also by
  software that wants to run code early.
* `debug_directory[]` - the debug entries; the CodeView entry names the PDB
  file of the build.
* `rich_header` - the build tool chain of the Microsoft compiler.
* `anomalies[]` - where the file deviates from the format.

**An anomaly is an observation, not a verdict.** Packed software,
installers, drivers and binaries that were built by hand produce anomalies;
the absence of an anomaly proves nothing either. And the engine never
executes the file, so it says nothing about its behaviour at runtime.

A file that is not a PE image is reported with the status `unsupported`, a
damaged one with `malformed`. Both are results: the exit code stays 0.

The JSON fields, anomalies, and limits are described in
[`API_CONTRACT.md`](API_CONTRACT.md) §10.

---

## 17. View the analysis history

Every `analyze` and every `batch` writes an entry into the SQLite database
of the investigation history (by default
`%LOCALAPPDATA%\MeowSec\history.db`).

```powershell
meowsec.exe history --limit 20
```

```json
{
  "database_path": "C:\\Users\\examiner\\AppData\\Local\\MeowSec\\history.db",
  "available": true,
  "sqlite_version": "3.51.2",
  "recovered": false,
  "entries": [
    { "id": 12, "timestamp_utc": "2026-11-25T10:58:23Z", "command": "analyze",
      "target": "C:\\Cases\\2026-014\\notes.txt", "sha256": "...",
      "files_analyzed": 1, "findings": 0, "verdict": "not-suspicious", "report_path": "" }
  ],
  "entry_count": 1
}
```

| Command | Meaning |
| --- | --- |
| `history --limit 50` | the number of entries to show (default 20) |
| `history --clear` | delete the stored entries |
| `history --recover` | move a damaged database aside (`*.damaged`) and create a new one |
| `history --history-db <file>` | use another database |

The history is a convenience for the analyst. It is **not** the place for
the evidence of a case: keep the reports and the manifest in the case
folder.

---

## 18. Understand the errors and the partial results

Every report has three lists that describe its quality:

| List | Meaning |
| --- | --- |
| `errors` | something did not work; the result is incomplete |
| `warnings` | something was done with a fallback; the result is usable |
| `notes` | information of the engines about the inspected file |

The file entry carries the status of the analysis of that file:

| `status` | Meaning |
| --- | --- |
| `ok` | the file was analysed completely |
| `partial` | the file was analysed, but not completely - `status_message` names the reason (e.g. `cannot open file for reading`) |
| `failed` | the file could not be analysed at all - `status_message` names the reason |

A scan that did not visit every file - because `--max-files` stopped it, a
directory could not be read or a symbolic link was skipped - ends with the
exit code **4** and sets `truncated` or adds a message to `errors`.

**A file that exists but could not be read completely is a different case.**
The scan visited the file, the report contains its entry with the status
`partial`, and the summary counts it in `files_partial` - while the exit
code of the scan stays **0**. A caller that only looks at the exit code
would believe that every file was read completely. It has to look at
`summary.files_partial` and at the status of every entry:

```json
"summary": { "files_analyzed": 2, "files_failed": 0, "files_partial": 1 }
```

Also in `format_extraction`, the status describes the **engine**, never the
file:

| Status | Meaning for the examiner |
| --- | --- |
| `ok` | the engine completed the inspection |
| `partial` | the inspection was incomplete (a limit was reached, the completeness could not be confirmed) |
| `unsupported` | the engine does not handle this format |
| `malformed` | the engine found the file damaged or truncated |
| `size-limit-exceeded` | the file is larger than the limit of the engine (64 MiB for a PDF) |
| `timeout` | the engine did not answer in time (30 s for the PDF helper) |
| `tool-unavailable` | the engine is not part of this installation - **the analysis of the file itself was complete** |
| `failed` | the engine failed unexpectedly |

A `tool-unavailable` status is not an error of the analysis: everything else
in the report is complete.

---

## 19. Where the data goes

| What | Where |
| --- | --- |
| the report | stdout, or the file of `--output` |
| the progress and the diagnostics | stderr |
| the log file | `logs\meowsec.log` next to the executable |
| the investigation history | `%LOCALAPPDATA%\MeowSec\history.db` |

The log file contains the operational events of the run. It never contains
the content of an evidence file, a report or a secret, and it is never
written to stdout. It can be switched off with the environment variable
`MEOWSEC_LOG_FILE=0`.

The environment variables that change the behaviour:

| Variable | Meaning |
| --- | --- |
| `MEOWSEC_LOG_FILE=0` | no log file |
| `MEOWSEC_LOG_DIR=<path>` | another directory for the log file |
| `MEOWSEC_HISTORY_DB=<path>` | another database for the history |
| `MEOWSEC_LOG_STDERR=1` | the log additionally on stderr (not recommended for a GUI - it mixes the log with the progress lines) |

---

## 20. A short checklist for a first case

1. Verify `MANIFEST.sha256` of the installation (§2).
2. `deps` - check that the engines you need are available (§3).
3. `manifest` the evidence and store the manifest in the case folder (§10).
4. `custody` the registration (§11).
5. `analyze` or `batch` the evidence, with `--output` into the case folder
   (§4, §5).
6. `custody-verify` the chain and keep the head hash as a checkpoint (§12).
7. `verify` the evidence against the manifest (§10).
8. Review the *findings*, the *notes* and the *errors* - not only the
   verdict (§15).

See [`DEMONSTRATION_GUIDE.md`](DEMONSTRATION_GUIDE.md) for the complete
12-step end-to-end investigation walkthrough.

---

## 21. Expansion deep dives and isolated metadata helpers (M11–M15)

In addition to `analyze`, `batch`, and the integrity commands, MeowSec provides
isolated image/media inspection inside `analyze` and four on-demand single-file
deep dives (which never run automatically during `batch`):

### 21.1 Image metadata (Exiv2) and audio/video inspection (MediaInfoLib)

Run `analyze` as usual on JPEG/PNG/TIFF images or WAV/MP4/AVI media files:

```powershell
meowsec.exe analyze "C:\Cases\2026-014\camera_evidence.jpg" --compact
meowsec.exe analyze "C:\Cases\2026-014\voice_memo.wav" --compact
```

* Image metadata uses deterministic precedence **ExifTool → Exiv2 (`meowsec_exiv2_helper.exe`) → built-in** and records the active provider in `metadata.provider`.
* Audio/video container and stream metadata appears under `format_extraction` (`engine: "mediainfo"`, bounded 64 KiB streaming with 16 MiB / 64-seek budgets).

### 21.2 Strings extraction and Shannon entropy (`strings`, `entropy`)

```powershell
meowsec.exe strings "C:\Cases\2026-014\memory_slice.bin" --min-length 4 --compact
meowsec.exe entropy "C:\Cases\2026-014\memory_slice.bin" --block-size 4096 --compact
```

Both produce schema `1.0` documents (`meowsec-strings`, `meowsec-entropy`).
Strings and entropy are indicators requiring human review, never verdicts.

### 21.3 Static PE structure inspection (`pe`)

```powershell
meowsec.exe pe "C:\Cases\2026-014\utility_stub.bin" --compact
```

Produces `meowsec-pe` (schema `1.0`) statically without loading or executing
the file. A non-PE file returns `status: "unsupported"` with exit code `0`.

### 21.4 Bounded file carving (`carve`)

Always scan read-only first, then export selectively into a dedicated empty
output directory:

```powershell
# 1. Scan-only (default — writes nothing)
meowsec.exe carve "C:\Cases\2026-014\memory_slice.bin" --compact

# 2. Explicit opt-in export (existing files are never overwritten; carved ZIPs are never extracted)
meowsec.exe carve "C:\Cases\2026-014\memory_slice.bin" --export-all --output-dir "C:\Cases\2026-014\carved" --compact
```

Exit code `2` means invalid usage (e.g., export requested without
`--output-dir`); exit code `4` with `exports[].status == "already-exists"`
means an existing file was protected from overwrite. For a complete guided
walkthrough on synthetic evidence, see [`DEMONSTRATION_GUIDE.md`](DEMONSTRATION_GUIDE.md).
