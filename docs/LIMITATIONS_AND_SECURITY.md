# MeowSec - limitations and the security model

This document states what MeowSec **can** do, what it **cannot** do and
which claims it deliberately does not make. Every limitation listed here was
verified - by the test suite, by the forensic validation matrix or by a
measurement; nothing is a guess.

Related documents:

* [`RELEASE_REPORT.md`](RELEASE_REPORT.md) - architecture, library inventory, and measured verification summary
* [`API_CONTRACT.md`](API_CONTRACT.md) - JSON schemas and status values
* [`CLI_REFERENCE.md`](CLI_REFERENCE.md) - commands, options, and exit codes
* [`QT_INTEGRATION.md`](QT_INTEGRATION.md) - the contract for a GUI that consumes the backend

---

## 1. The security model of the analysis

### 1.1 What the tool does with the evidence

| Property | How it is realised |
| --- | --- |
| **read only** | every file is opened with read access only; no command writes to an analysed file. The digests of the evidence are compared before and after every inspection in the test suite. |
| **no execution** | an analysed file is never started, never loaded as a library and never passed to a shell. The backend reads `argv` directly; there is no shell anywhere in the code. |
| **no extraction** | the archive engine lists the entries of an archive and never unpacks it; the PDF engine reads the structure of a document and never writes a copy of it. |
| **no rendering** | no page of a PDF is rendered, no preview is produced, no thumbnail is written. |
| **bounded work** | the archive listing stops at 1000 entries, at 512 bytes of name per entry and at 1 MiB of name bytes; the PDF engine refuses a document above 64 MiB and answers at most 4 MiB. |
| **the PDF library is contained** | QPDF runs in a separate helper process (`meowsec_pdf_helper.exe`) with a hard limit of 30 seconds and an output limit of 4 MiB. A defect of the parser can therefore not corrupt the analysis of the main process. This is a **security containment**, not a licensing workaround. |
| **no shell, ever** | external tools are started from an absolute path with a quoted argument list and are killed after their time limit. |
| **streaming** | the digests and the file header are read in chunks of 1 MiB; a large file is never loaded completely into the memory. The exception is the PE inspection: the parser library works on a buffer, so the file is read into the memory once, bounded by `--max-file-bytes` (64 MiB by default). |
| **honest reporting** | a missing engine, a reached limit, a damaged file and a file that could not be read are **reported**, never silently skipped. |

### 1.2 What the command writes

| | Where | Why |
| --- | --- | --- |
| the report | stdout, or the file of `--output` | the result of the command |
| the diagnostics | stderr | the progress lines and the error messages |
| the log file | `logs\meowsec.log` next to the executable | the operational events of the run; it never contains the content of an evidence file, a report or a secret, and it is never written to stdout |
| the history | `%LOCALAPPDATA%\MeowSec\history.db` | the investigations of the machine; `--history-db` and `MEOWSEC_HISTORY_DB` change the path |

The backend writes nothing else, and never into the folder of the evidence.

---

## 2. Confirmed limitations

### 2.1 The archive engine has no time limit of its own

The archive inspection (libarchive) runs **inside the analysis process**.
The entry, name and size limits bound the work, but a parser defect or a
deliberately crafted archive can slow a scan down. The PDF engine does not
have this problem because it has its own process boundary.

**Consequence for a GUI:** a scan can take a long time. The GUI needs its
own time limit and a cancel button; it must not block the interface while
waiting.

### 2.2 The archive listing is limited to 1000 entries

An archive with more entries is reported as `partial` with
`entries_truncated: true` and `reported_entry_count` naming the number the
archive claims. **The limit was not removed and is not going to be removed**:
it bounds the memory and the time of the examination.

### 2.3 The PDF inspection is limited to 64 MiB

A document above the limit is reported as `size-limit-exceeded` and is not
parsed at all. The limit exists because QPDF reads the document into the
memory of the helper process.

### 2.4 The built-in YARA fallback supports a reduced rule language

The native YARA engine (libyara 4.5.5) is linked into the executable and
supports the full rule language. The built-in fallback engine supports a
subset; a rule that uses an unsupported construct is **reported**, never
silently ignored. The report always names the engine that produced a match
(`findings[].source`: `yara`, `mini-yara` or `builtin-rules`).

### 2.5 ExifTool is optional and is not part of the release

Without `exiftool.exe` in `tools\` or in the PATH, the built-in metadata
reader is used. It reads the PE headers, the common image headers and the
PDF header - not the EXIF, the IPTC, the XMP or the document properties.
The report states this in `metadata.provider` and in `metadata.notes`, and
the `dependencies` section names the fallback.

**The ExifTool path was not validated** in the environment in which this
release was prepared: the tool was not installed there.

### 2.6 The Windows access time is unreliable

On many systems the access time is updated lazily or not at all
(`NtfsDisableLastAccessUpdate`). MeowSec measures the behaviour of the
system it runs on and reports a **confidence** and a **note** with every
timestamp; a value that could not be read is reported as
`"available": false` with `"utc": null`. The timestamps are never invented
and the local time is never silently treated as UTC.

**The behaviour of FAT and exFAT was not validated** in this environment:
do not assume NTFS timestamp behaviour on FAT or exFAT volumes.

### 2.7 The batch report has no aggregate size limit

There is no limit for the total size of the report of a folder scan. The
measured worst case is about **3.1 MiB per archive**; 50 archives with 1000
long entry names produce about **143 MiB** of stdout in about 3 seconds.

**Consequence for a GUI:** a large JSON document affects the
responsiveness of the interface and the memory of the client. Use
`--max-files`, read the answer only after the process has finished, parse it
once and keep only the parts the interface needs.

### 2.8 The PE inspection reads the file into the memory

The parser library of the PE engine (pe-parse) works on a buffer: it needs
the whole file once. The engine therefore reads the file into the memory and
bounds it with `--max-file-bytes` (64 MiB by default, the value of the PDF
engine). The limit is `--max-file-bytes` (64 MiB by default; see
[`CLI_REFERENCE.md`](CLI_REFERENCE.md)).

The PE engine has no time limit of its own: a file with a huge import table
needs time. The lists of the imports, the exports and the resources are
bounded (4096, 4096, 1024 entries); the true count is always reported, also
when the list was cut.

### 2.9 Other limits of the command line

* There is no `--` separator: a file whose name starts with a dash cannot be
  addressed.
* There are no abbreviations: `--max` is not `--max-files`.
* There is no `--json` / `--format` switch: the output is always JSON.
* There is no input from stdin.
* The manifest, the custody and the timeline documents use the schema 1.0;
  only `analyze` and `batch` use the schema 1.1.

---

## 3. The PDF status `ok` - what it means (decision F-3)

**Decision of the owner: the status behaviour of the PDF engine is not
changed.**

A PDF document that was cut in half is reported with

```json
"format_extraction": {
  "status": "ok",
  "engine": "qpdf",
  "result": { "pdf_version": "1.7", "page_count": 1, ... },
  "notes": [
    "the PDF parser reported: evidence: file is damaged",
    "the PDF parser reported: evidence: can't find startxref",
    "the PDF parser reported: evidence: Attempting to reconstruct cross-reference table"
  ]
}
```

The reason is technical: the PDF parser **recovered** the document - it
rebuilt the cross-reference table and produced a usable structure - and
reported the recovery as warnings. The engine follows the exit code of the
helper, and the helper reports success.

**What `ok` means:**

> The inspection completed according to the helper. The structure of the
> document was read and the result is the structure the parser produced.

**What `ok` does not mean:**

* it does **not** mean that the document is structurally perfect;
* it does **not** mean that the document was not damaged;
* it does **not** replace the review of the notes.

**Rule for the examiner and for a GUI:** whenever the inspection of a PDF
carries notes, the notes are part of the result. A note that names a damage
of the parser has to be reviewed and reported - the status alone does not
carry it. The same applies to the other status values: `malformed` is a
statement about the parser, not a verdict about the file.

---

## 4. The exit code 0 of a batch scan (decision F-5)

**Decision of the owner: the exit-code contract is not changed.**

When a scan visits every file but the content of one file cannot be read
completely (another process holds it open, for example), the report contains

```json
"summary": { "files_analyzed": 2, "files_failed": 0, "files_partial": 1 }
```

and the entry of that file has the status `partial` with the reason
`cannot open file for reading`. The **exit code of the scan stays 0**, and
the reason is that the scan itself was complete: every file was visited,
and the one that could not be read appeared in the report with its own
status.

**What exit code 0 means:**

> The command ran and produced its report.

**What exit code 0 does not mean:**

* it does **not** mean that every file was read completely;
* it does **not** mean that the file is safe;
* it does **not** mean that no file was skipped silently - skipped files
  are listed in `errors` and set the exit code 4.

**The rule for every consumer of the report** - a script, a GUI, a
pipeline:

> **Do not decide from the exit code alone whether every file was
> analysed.** Read `summary.files_partial`, `summary.files_failed` and the
> `status` of every entry in `results`.

The exit code 4 is reserved for the cases in which the scan itself was
incomplete: `--max-files` stopped it, a directory could not be read, a
symbolic link was skipped, or the investigation history could not be
written.

This behaviour is documented consistently in
[`CLI_REFERENCE.md`](CLI_REFERENCE.md) §1.2,
[`QT_INTEGRATION.md`](QT_INTEGRATION.md) §5 and
[`INTEGRATION_HANDOFF.md`](INTEGRATION_HANDOFF.md) §2 (row V9c).

---

## 5. The claims MeowSec does not make

| MeowSec does **not** claim | What it reports instead |
| --- | --- |
| "this file is malware" | the findings: indicators with their evidence, their severity and the reason why they are indicators |
| "this file is safe" | the absence of findings with the loaded rules - which is not a proof |
| "this file is clean" | nothing; there is no such verdict in the contract |
| "this file was created at that time by that person" | the file system times with their source, their semantics and their reliability, and the free-text custody records |
| "the chain of custody proves who did what" | the hash chain of the events, which detects changes relative to a trusted checkpoint |
| "the analysis is tamper-proof" | the detection of a change between two measurements of a digest |
| "the document is structurally perfect" (a PDF) | the result of the inspection and the warnings of the parser |
| "the archive contains what it should" | what the archive states about its entries; an archive can lie about the size, the time and the name of its entries |
| "the optional engines are installed" | the state of every engine in the `dependencies` section, with the fallback that was used |
| "this file is encrypted" (a high entropy) | the entropy of the file and of its blocks, in bits per byte; a high entropy shows that the bytes are hard to predict, it does not show a cause |
| "this string is a URL, an IP address, a registry path or a command" | the text of the region, its offset and its encoding; MeowSec does **not** classify the content of a string |
| "this executable is packed or malicious" | the structure of the PE file: the sections, the imports, the exports, the TLS callbacks, the debug entries - and the structural anomalies, which are observations and never a verdict |
| "the build timestamp proves when the file was built" | the timestamp as it is written in the file, with the note that anybody can write it |
| "the imports prove what the program does" | the libraries and the functions that the loader has to resolve; MeowSec never executes the file and says nothing about its behaviour at runtime |
| "the certificate proves the publisher" | the position and the size of the certificate table; the content of the certificate is not decoded and the chain is not verified |

The `disclaimer` field of the reports carries the same statement:

> Findings are indicators that require human verification. A finding does
> not prove that a file is malicious, and the absence of findings does not
> prove that a file is safe.

---

## 5.1 The indicators of the content analyses (phase M11)

The commands `strings` and `entropy` produce **indicators**, never verdicts.
The rules are the same as the ones of the detection engine:

| The indicator | What it shows | What it does **not** show |
| --- | --- | --- |
| a string | that the region of the file contains these readable characters, at this offset, in this encoding | that the string is a URL, an IP address, a registry path, a command, a password or anything malicious; MeowSec does not classify the content of a string |
| a high entropy | that the bytes of the region are hard to predict | that the region is encrypted, compressed, packed or malicious; an image, an archive and a database have a high entropy as well |
| a low entropy | that the bytes of the region are predictable | that the file is safe, benign or uninteresting |

The reports of the two commands carry the same `disclaimer` as the other
documents:

> Findings are indicators that require human verification. A finding does
> not prove that a file is malicious, and the absence of findings does not
> prove that a file is safe.

The two commands read the file and nothing else: no classification of the
strings, no automatic extraction, no execution of the evidence.

---

## 5.2 The indicators of the PE inspection (phase M12)

The command `pe` produces **observations**, never verdicts:

| The observation | What it shows | What it does **not** show |
| --- | --- | --- |
| a section with the flag `MEM_EXECUTE` | that the image has a part of the file that is mapped executable | that the code in it is malicious; the .text section of every program has this flag |
| an imported function | that the loader has to resolve this symbol | that the program calls it; the import may be unused |
| a TLS callback | that the image has functions that run before the entry point | that they are malicious; the legitimate runtime libraries use them |
| a structural anomaly | that the file deviates from the format of the PE | that the file is malicious, packed or tampered with; installers, drivers and hand written binaries produce anomalies |
| the Rich header | which build tools produced the image | who built it and when; the header is not a signature |
| the debug directory | which debug information the compiler left in the file | that the file was not modified afterwards |

The engine never loads the file as an image, never starts it, never maps it
executable and never writes it. The digest of the evidence is the same
before and after the inspection.

The JSON fields and statuses are documented in [`API_CONTRACT.md`](API_CONTRACT.md) §10.

---

## 5.3 File carving limitations and write-path safety (phase M15)

The `carve` command detects signatures and validates contiguous boundaries for
six formats only (JPEG, PNG, PDF, ZIP, GIF, BMP). It does **not** perform raw
disk acquisition, partition recovery, or fragmented file reconstruction:

* **Contiguous bytes only**: fragmented files cannot be reliably recovered.
* **PDF `%%EOF` ambiguity**: PDF carving stops at the first `%%EOF` marker;
  PDFs with incremental updates may be truncated and embedded `%%EOF` text may
  end a candidate early.
* **BMP header-derived size**: BMP end boundaries derive from `bfSize`; pixel
  data is not decoded.
* **ZIP archives are never extracted**: carved ZIPs are written as raw byte
  ranges only; compressed member payloads are not decompressed or verified, and
  ZIP64 archives are not decoded.
* **Write-path safety**: default mode is scan-only; exports require an explicit
  `--output-dir`, use generated ASCII filenames only (ignoring any untrusted
  embedded names), enforce canonical parent containment, open files exclusively
  with Win32 `CREATE_NEW` (never overwriting existing files), never modify
  source evidence, and never execute carved files. See
  [`API_CONTRACT.md`](API_CONTRACT.md) §11.

---

## 6. The absence of YARA matches

The YARA matching answers the question: **did one of the loaded rules
match this file?** A file without a match is a file for which none of the
loaded rules fired.

That is not a proof of anything about the file:

* the rule set may not cover the case at all (the delivered rules are
  demonstration rules that describe containers and markers);
* the built-in fallback engine implements only a subset of the rule
  language;
* a rule that does not match is a statement about the rule, not about the
  file.

A deployment without a rule directory loads no rules at all and says so
(`no YARA rules loaded`). In that state the report contains **no** pattern
matching, and the absence of findings carries no information whatsoever.

---

## 7. The custody chain is not a signature

The chain of custody is an append-only text file in which every event
carries the hash of the previous one. It detects:

* a changed, a removed or a reordered event;
* a gap in the sequence;
* a duplicated event;
* an interrupted write.

It does **not**:

* authenticate the actor - `--actor` is the text that the operator typed;
* protect against an attacker who can rewrite the whole chain and the
  checkpoint at the same time;
* witness anything: there is no external time stamp authority.

The verification therefore compares a chain against a **trusted
checkpoint** - the head hash that was recorded at a trustworthy moment, or
the head that the local database knows. The detection of a change is
relative to that checkpoint and to nothing else.

---

## 8. What was not validated in this environment

The following paths were **documented but not executed** in the environment
in which this release was prepared. They are listed here so that no reader
mistakes them for verified behaviour:

| Path | State |
| --- | --- |
| the full metadata extraction with ExifTool | not executed - the tool was not installed |
| the external YARA command line tool | not executed - the native engine that is linked in was used and is tested |
| the timestamp semantics of FAT and exFAT | documented, not measured |
| a PDF that needs more than 30 seconds | not executed (the limit and the status are implemented and unit tested) |
| an encrypted PDF | not executed (the status of the engine is implemented and unit tested) |
| the Microsoft address sanitizer build | not available in this toolchain |

The forensic validation matrix reached the same result: **80 of the 85 rows
passed, 2 failed (retained intentionally by owner decision: F-3 and F-5)
and 3 were not tested** (expanded in M16 to 107 rows: 99 PASS, 6 NOT TESTED,
2 known FAIL; see [`RELEASE_REPORT.md`](RELEASE_REPORT.md) §7 and §9).

---

## 9. The licensing position

> **The redistribution terms of the bundled Microsoft Visual C++ runtime
> have not been confirmed by a legal review.**

The package bundles the runtime
(`MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`) so that it
starts on a machine without the redistributable. The notice in
`LICENSES\msvc-runtime.txt` names the governing document and its URL and
**does not reproduce a text that is not available offline** - no licence
text is invented anywhere in this project.

Before the package is distributed outside the organisation, the position has
to be confirmed by the party that releases it. The alternative is a build
without the runtime (`scripts\package-release.ps1 -WithoutRuntime`) and the
*Microsoft Visual C++ 2015-2022 Redistributable (x64)* on the target
machine.

Every other bundled component is under a permissive licence and its notice
is in the `LICENSES` folder; the inventory is in `DEPENDENCIES.txt`. **No
copyleft component is linked or bundled.**

---

## 10. The state of the release

| | |
| --- | --- |
| Version | 0.1.0 |
| Report schema | 1.1 for `analyze` and `batch`, 1.0 for the other documents |
| Test suites | 25 suites, 1243 checks, 100 % passing, no compiler warning in a clean Release build |
| Forensic validation matrix | 85 rows: 80 pass, 2 fail (decisions F-3 and F-5), 3 not tested |
| Package | 40 files, 23.2 MiB, checked by `MANIFEST.sha256` (39 entries) and by `scripts\verify-release.py` (73 checks) |
| Open decisions | F-3 (the status of a recovered PDF) and F-5 (the exit code of a batch with an unreadable file) - both documented in chapter 14 of the matrix, with the current behaviour unchanged |
