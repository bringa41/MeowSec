# MeowSec - the Qt 6 integration contract

This document is the **verified** contract between the MeowSec backend and a
Qt 6 front end. Every statement was checked against the implementation
(`src/cli/cli_options.cpp`, `src/cli/main.cpp`, `src/reporting/report_generator.cpp`,
`src/platform/process_runner.cpp`) and against real runs of `meowsec.exe`
from the development build.

Related documents:

* [`CLI_REFERENCE.md`](CLI_REFERENCE.md) - every command, every option, every
  document and every exit code
* [`API_CONTRACT.md`](API_CONTRACT.md) - the JSON contract of the documents
* [`qt_examples/`](qt_examples/) - ten source-reviewed Qt 6 example programs
* [`INTEGRATION_HANDOFF.md`](INTEGRATION_HANDOFF.md) - the checklist for the
  GUI partner: what is verified here and what has to be verified there
* [`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) - security boundaries,
  limits, and known edge cases (including F-3, F-5, and carving scope)
* [`RELEASE_REPORT.md`](RELEASE_REPORT.md) - architecture overview, library inventory,
  and verification summary

---

## 1. The process model

MeowSec is a **console application**. The GUI drives it with `QProcess`,
reads one JSON document from stdout and reacts to the exit code. The backend
contains no Qt code and none will be added.

```
  +-------------------+          stdout (one JSON document)   +------------------+
  |  meowsec.exe     | ---------------------------------->  |  Qt front end    |
  |  (no Qt, no GUI) |                                      |  (QProcess)      |
  +-------------------+          stderr (progress, errors)   +------------------+
          |                            ------------------>          |
          |                                                            |
          +-- exit code (0..6) ---------------------------------------+
```

Three rules follow from this architecture and are checked by the test suite:

1. **stdout carries exactly one JSON document** - except for `--help`,
   which prints the help text. The logger never writes to stdout
   (`docs/TECHNICAL_DECISIONS.md`, ADR-0016).
2. **stderr carries the operational messages** - the progress lines and the
   error messages. Every message starts with `meowsec: `. **They are never
   JSON and must never be parsed as JSON.**
3. **The exit code is the primary signal**, the JSON document is the content.

### 1.1 The streams, verified

| Situation | stdout | stderr | exit code |
| --- | --- | --- | --- |
| `analyze` of a readable file | the report | empty | 0 |
| `analyze` of a missing file | **empty** | `meowsec: the file '...' does not exist` | 3 |
| `analyze` of a target that is not a file (a directory) | **the report**, with `results[0].status: "failed"` | `meowsec: the file could not be analysed: path is not a regular file` | 3 |
| `analyze` of a file that exists but cannot be read (a locked file) | **the report**, with `results[0].status: "partial"` | `meowsec: the file could not be analysed: ...` | 4 |
| `analyze` with an unknown option | **empty** | `meowsec: unknown option '--x'. ...` | 2 |
| `batch` of a folder | the report | one progress line per file | 0 |
| `batch` with `--max-files` reached | the report, `truncated: true` | progress lines | 4 |
| `verify` of a changed file | the report, `status: "changed"` | empty | 6 |
| Any command with `--output` | the report | empty | as above |

**The exit code alone does not tell whether a report exists.** The exit
code 3 has two causes: a target that does not exist (stdout is empty) and a
target that could not be analysed (stdout holds a valid report whose file
entry has the status `failed`). The exit code 2 always comes with an empty
stdout.

A target that exists but cannot be read completely (a file that another
process holds open) is a **partial** analysis: the report exists, the file
entry has the status `partial` and the exit code is **4**, not 3. The GUI
has to look at `results[0].status` to tell the two apart.

Therefore the GUI must look at the stdout **first** and use the exit code
for the reaction:

```cpp
// The order matters: is there a report at all?
if (standardOutput.trimmed().isEmpty()) {
    // No report: the command failed before it could produce one.
    // The exit code and the stderr text explain why.
} else {
    // There is a report: show it. The exit code says how complete it is.
}
```

---

## 2. Finding the backend

The backend is delivered as a **portable folder**, not as a single
executable. The GUI must therefore locate the whole folder, not just the
executable.

| Artefact | Where it has to be |
| --- | --- |
| `meowsec.exe` | next to the GUI executable |
| `meowsec_pdf_helper.exe` | next to `meowsec.exe` (QPDF PDF inspection) |
| `meowsec_exiv2_helper.exe` | next to `meowsec.exe` (Exiv2 image metadata, GPL-2.0-or-later) |
| `meowsec_media_helper.exe` | next to `meowsec.exe` (MediaInfoLib audio/video inspection) |
| the runtime DLLs (20 in the release package: 17 dependency DLLs + 3 MSVC runtime DLLs) | next to `meowsec.exe` |
| `resources/magic/magic.mgc` | `resources/magic/` below `meowsec.exe` |
| `resources/yara_rules/*.yar` | `resources/yara_rules/` below `meowsec.exe` |

### 2.1 The rules

* **Resolve the path relative to the application**, never through `PATH` and
  never relative to the current working directory:

  ```cpp
  const QString executable = QDir(QCoreApplication::applicationDirPath())
                                 .filePath(QStringLiteral("meowsec.exe"));
  if (!QFileInfo::exists(executable)) {
      // The installation is incomplete: show a message, do not start a process.
  }
  ```

* **Never start `meowsec.exe` with a working directory outside the portable
  folder.** The Windows loader resolves the DLLs next to the executable, and
  the backend resolves the magic database, the YARA rules and the helper
  process relative to its own executable. Setting the working directory to
  the folder of `meowsec.exe` is nevertheless recommended, so that a relative
  path in the arguments means what the examiner expects.

* **The whole folder has to be deployed.** `meowsec.exe` alone does not
  start: the loader cannot find the runtime libraries (for example
  `magic-1.dll` or `libcrypto-3-x64.dll`).

### 2.2 What happens when the deployment is incomplete

| Missing | Behaviour of the backend |
| --- | --- |
| a runtime DLL of `meowsec.exe` | **the process starts and dies immediately.** The Windows loader terminates it with `STATUS_DLL_NOT_FOUND` (`0xC0000135`), which arrives as the exit code **3221225781**. `QProcess` reports this as a finished process with that exit code, **not** as `FailedToStart`, and stdout stays empty. |
| `meowsec_pdf_helper.exe`, `meowsec_media_helper.exe`, or one of their DLLs | the backend continues; the optional format inspection reports `status: "tool-unavailable"`. The **exit code stays 0**. |
| `meowsec_exiv2_helper.exe` or one of its DLLs | the backend continues; image metadata falls back cleanly along `ExifTool -> Exiv2 -> built-in` and `dependencies[name=exiv2].available` is `false`. The **exit code stays 0**. |
| `resources/magic/magic.mgc` | the backend continues; the file type detection falls back to the built-in signature table and the `dependencies` section of the report says so. |
| the YARA rules | the backend continues; the built-in rule set is used and the `dependencies` section says so. |

**An exit code outside 0..6 is never a verdict of the backend.** It means the
process died before it could work: in the measured case a runtime library
next to `meowsec.exe` was missing. The GUI has to classify it as a
**deployment failure** and tell the examiner that the installation is
incomplete - not as a failed analysis.

The backend checks its deployment for all three helper executables
(`meowsec_pdf_helper.exe`, `meowsec_exiv2_helper.exe`,
`meowsec_media_helper.exe`) **before** starting them
(`src/platform/pe_imports.cpp`), so the Windows loader cannot show a modal
dialog for a missing helper runtime DLL. For `meowsec.exe` itself the check is
the responsibility of the installer, because a missing DLL of the main
executable is fatal for any process.

---

## 3. Passing the arguments

**There is never a shell.** `QProcess::setArguments()` hands the arguments
directly to the process:

```cpp
QProcess process;
process.setProgram(executable);
process.setArguments({QStringLiteral("analyze"), absolutePath, QStringLiteral("--compact")});
process.start();
```

Consequences:

* A path with **spaces** needs no quoting.
* A path with **Unicode** characters needs no encoding step; the backend
  converts the wide arguments to UTF-8 itself
  (`docs/TECHNICAL_DECISIONS.md`, the path handling rule).
* A path with a **quote** in it needs no escaping.
* The GUI must **never** build a command line string and never use
  `QProcess::start(const QString&)` with a shell string.

### 3.1 The order of the arguments

The command comes first, the target second, the options after that. The
options may also appear before the target - the parser accepts both. The
canonical form used by the examples is:

```
meowsec <command> [target] [options]
```

The complete list of the options is in [`CLI_REFERENCE.md`](CLI_REFERENCE.md)
§2. There are no abbreviations and no `--` separator.

### 3.2 The options that the GUI should use

| Situation | The options |
| --- | --- |
| a single file, the result is parsed in memory | `analyze <file> --compact` |
| a single file, the report is stored in the case folder | `analyze <file> --compact --output <case>/<name>.json` |
| a folder | `batch <folder> --compact --quiet --max-files <n>` |
| the owner of the file is needed | add `--owner` (it is slower) |
| a large folder | `batch <folder> --compact --quiet --max-files 5000` |

`--compact` only affects stdout; a file written with `--output` is always
pretty printed. `--quiet` suppresses the progress lines on stderr; the error
messages stay.

---

## 4. Reading the answer

### 4.1 The UTF-8 question

The backend writes UTF-8 without a byte order mark. `QJsonDocument::fromJson()`
decodes UTF-8 by definition, so the report is read with:

```cpp
QJsonParseError parseError{};
const QJsonDocument document = QJsonDocument::fromJson(standardOutput, &parseError);
```

**Do not** read the report with `QString::fromUtf8()` and then parse it as
text: that step is unnecessary and adds a second place where an encoding
problem can hide.

The stderr is read with `QString::fromUtf8()` because it is plain text for
the user interface.

### 4.2 The two questions after every run

```cpp
// 1. What happened? The exit code.
// 2. What did it find? The JSON document.
```

The exit code decides the **reaction**, the document decides the **content**.
They are independent: exit code 0 with three findings is a successful
analysis with findings, exit code 6 with a complete report is a completed
verification that found a discrepancy.

### 4.3 The size of the answer

The report of a folder scan can be large. Measured in the release build of
this phase: 50 ZIP archives with 1000 entries each, every entry name 512
control characters long, produce a report of **143.2 MiB** on stdout
(**2.86 MiB per archive**), in 3.0 s. The M8.3 review measured the same
worst case with 165 MB; the exact number depends on the file names.

Therefore:

* read the answer **only after the process has finished**;
* use `--max-files` for a folder;
* parse the document once and keep only the parts the interface needs;
* do not put 143 MB into a `QJsonDocument` in the view model - parse it, keep
  a summary, page the details.

---

## 5. The outcome model

The GUI has to distinguish **eleven** outcomes: seven come from an exit code
of the contract (0 to 6), one comes from an exit code **outside** the
contract, and three are situations in which the process itself failed. The
classification is in `docs/qt_examples/meowsec_client.h`
(`meowsec::Outcome`).

| Situation | Signal | What the GUI does |
| --- | --- | --- |
| the analysis ran | exit code 0, stdout is valid JSON | show the report |
| the analysis is incomplete | exit code 4, stdout is valid JSON | show the report, mark it as incomplete, show `errors`; the exit code 4 also covers a history database that could not be written (the report itself is complete in that case) |
| the target is gone | exit code 3, stdout is **empty** | show the message of stderr |
| the target could not be analysed | exit code 3, stdout holds a report with `status: "failed"` | show the report and the `status_message` of the file |
| the GUI built the command wrong | exit code 2, stdout is **empty** | log the argument list, show a generic message |
| the report could not be written | exit code 5 | show the message of stderr |
| the verification found a discrepancy | exit code 6, stdout is valid JSON | show the result of the verification - this is **not** an error dialog |
| the backend crashed | exit code 1, or `QProcess::CrashExit` | show the message of stderr, report the failure |
| the installation is incomplete | an exit code **outside 0..6** (for example 3221225781 = `STATUS_DLL_NOT_FOUND`) | tell the examiner that the deployment is incomplete; the stdout is empty |
| the backend did not start | `QProcess::FailedToStart` | show `errorString()`, check the installation |
| the backend did not finish in time | the client terminated it | show "terminated after the time limit" |
| the answer is not JSON | exit code 0 but the parse fails | report the failure; do not show an empty report |

### 5.1 The rule that separates the two kinds of failure

> **A valid JSON document is a result, whatever the exit code says.
> An empty stdout is a failure.**

The backend writes the report **before** it decides the exit code. A report
that exists is always a report that can be shown, even when the exit code
is 3, 4 or 6. The reverse does not hold: an exit code of 2 or 5 comes with
an empty stdout (there is nothing to show).

The GUI therefore never decides "there is nothing to show" from the exit
code alone. It decides it from the stdout.

### 5.2 Exit codes of the commands, per situation

The complete table is in [`CLI_REFERENCE.md`](CLI_REFERENCE.md) §1.2. The
short version:

| Code | Meaning | A report exists? |
| --- | --- | --- |
| 0 | the command completed | yes |
| 1 | an internal error | no |
| 2 | invalid usage | no |
| 3 | the target does not exist, is not a regular file, or the analysis of it failed | **no** when the target does not exist, **yes** when the analysis of an existing target failed |
| 4 | the analysis is partial (the scan was stopped, a directory could not be read, a symbolic link was skipped, or the history could not be written) | yes |
| 5 | the report or the database could not be written | yes (the report is on stdout, the *file* failed) |
| 6 | the verification found a discrepancy | yes |

### 5.3 Exit code 0 does not mean that every file was analysed

This is the one rule of the contract that is easy to get wrong.

A `batch` scan that visits every file but cannot read the content of one of
them completely (another process holds the file open) ends with the exit
code **0**. The scan itself was complete; the affected file appears in the
report with the status `partial` and is counted in `summary.files_partial`:

```json
"summary": { "files_analyzed": 2, "files_failed": 0, "files_partial": 1 }
```

The exit code 4 is reserved for the case in which the **scan** was
incomplete: `--max-files` stopped it, a directory could not be read or a
symbolic link was skipped (and for the history database that could not be
written).

**The GUI therefore has to look into the report** whenever it shows the
result of a scan:

```cpp
const QJsonObject summary = document.object.value(QStringLiteral("summary")).toObject();
const int partial = summary.value(QStringLiteral("files_partial")).toInt();
const int failed  = summary.value(QStringLiteral("files_failed")).toInt();
if (partial > 0 || failed > 0) {
    // The scan ran, but not every file was read completely.
    // Show the affected files; do not report the scan as complete.
}
```

The same applies to a single file: the GUI reads `results[0].status` and
`results[0].status_message` instead of relying on the exit code.

The behaviour is documented in
[`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) §4 and in
[`CLI_REFERENCE.md`](CLI_REFERENCE.md) §1.1. It is the open finding F-5 of
the validation matrix; the behaviour was deliberately not changed.

---

## 6. Reading a report of the schema 1.0 and of the schema 1.1

`analyze` and `batch` use the schema **1.1** since M8.3. The only difference
to the schema 1.0 is the additional key `format_extraction` in the entry of a
file. All other documents (`version`, `history`, `deps`, `manifest`,
`custody`, `custody-verify`, `verify`, `timeline`) keep the schema **1.0**.

### 6.1 The parsing strategy

| Situation | The rule |
| --- | --- |
| a key is missing | read it with `value()` and a default; a missing key is never an error |
| a key is unknown | ignore it; a report of a future version must not break the GUI |
| a value has an unknown type | use the default; never crash on a cast |
| a status value is unknown | show it as "unknown"; never map it to a success |
| the `result` of `format_extraction` is `null` | the engine produced nothing; show the status, not an empty result |

The rule that matters most: **`QJsonObject::value()` never throws and never
crashes.** The GUI reads the fields it knows and ignores the rest. A report
of a future schema version is therefore always readable.

### 6.2 `format_extraction`

The key is present **only** when an optional engine applies to the file. It
is **omitted** (not empty, not null) for a file of a format that no engine
handles - for example for a JPEG image.

```cpp
const QJsonValue value = file.value(QStringLiteral("format_extraction"));
if (value.isUndefined()) {
    // The schema 1.0, or a format that no optional engine handles.
    return;
}
const QJsonObject inspection = value.toObject();
const QString status = inspection.value(QStringLiteral("status")).toString();
```

The eight status values and their meaning for the interface:

| Status | What it means | What the GUI shows |
| --- | --- | --- |
| `ok` | the engine ran and read the file | the result |
| `partial` | the engine read part of the file | the result and the note |
| `unsupported` | the engine does not handle this format | "not supported by the engine" |
| `malformed` | the engine found a damaged file | "the file is damaged" - **never** a verdict about the file |
| `size-limit-exceeded` | the file is too large for the engine | the limit |
| `timeout` | the engine did not finish in time | the time limit |
| `tool-unavailable` | the engine is not installed in this deployment | "the inspection is not available" - **the analysis itself was complete** |
| `failed` | the engine failed unexpectedly | the error text |

The `engine` decides the structure of `result`:

* `libarchive`: `archive_format`, `compression_filter`, `entry_count`,
  `reported_entry_count`, `entries_truncated`, `entries` (with `path`,
  `size_bytes`, `file_type`, `mode`, `modified_utc`, `encrypted`, `flags`,
  `unusual_reasons`)
* `qpdf`: `pdf_version`, `page_count`, `encrypted`, `linearized`,
  `document_information`
* `mediainfo`: `general`, `stream_counts` (`video`, `audio`, `text`, `other`),
  `video_streams[]`, `audio_streams[]`, `text_streams[]`, `streaming`
  (`chunk_bytes`, `bytes_fed`, `seeks`, `budget_reached`), `truncated`

These three structures are not interchangeable. `engine_version` may be `null`;
never replace it with a guess.

The full example is `docs/qt_examples/example_06_format_inspection.cpp`.

---

## 7. The progress and the long running operations

### 7.1 The progress lines

The backend writes one line per file to stderr during a scan:

```
meowsec: analysing many\f0.bin (1/5)
meowsec: analysing many\f1.bin (2/5)
```

The format is a hint, **not a contract**. The GUI may parse it with a
regular expression to fill a progress bar, but it must not depend on it: the
count is only known when the scan has finished.

A single file analysis produces no progress line. With `--quiet` there is no
progress line at all.

### 7.2 Never block the interface

A folder scan runs for minutes. The GUI must:

* start the process and return to the event loop;
* read stdout and stderr in `readyReadStandardOutput` /
  `readyReadStandardError`;
* react to `finished`;
* offer a cancel button that calls `terminate()`, and `kill()` after a
  grace period.

`QProcess::waitForFinished()` blocks the event loop and freezes the
interface. It is acceptable for `version` and `deps` (milliseconds) and for
the analysis of a single file (usually well under a second), but not for a
folder scan.

The complete example is `docs/qt_examples/example_07_async_batch.cpp`.

### 7.3 The time limits of the helper processes

Each isolated helper has a hard wall-clock time limit enforced by the backend:
`meowsec_pdf_helper.exe` (30 s), `meowsec_exiv2_helper.exe` (10 s), and
`meowsec_media_helper.exe` (10 s). The host process itself has no global time
limit (in-process engines such as `libarchive`, `pe-parse`, `strings`,
`entropy`, and `carve` rely on input/candidate size caps). A GUI that wants a
hard time limit for the whole command has to implement one itself (a `QTimer`
that terminates the process).

---

## 8. Cleaning up the process

* **On the normal path** the process ends by itself; `finished` is emitted
  and the `QProcess` object can be destroyed.
* **On cancellation** call `terminate()` and, after a grace period of about
  two seconds, `kill()`.
* **On the closing of the window** the backend must not stay behind. The
  example connects `aboutToQuit` to the same termination code. A backend
  that is killed in the middle of a write of the report file leaves a
  truncated file; the report of a killed run must therefore be treated as
  unusable.
* The backend itself never leaves a child process behind: every helper process
  (`meowsec_pdf_helper.exe`, `meowsec_exiv2_helper.exe`,
  `meowsec_media_helper.exe`) is started and waited for
  (`src/platform/process_runner.cpp`), and the backend has no worker threads
  of its own.

---

## 9. The logging of the backend

The backend writes a rotating log file to the `logs` directory next to
`meowsec.exe`.

* **This log is not part of the interface between the backend and the GUI.**
  The JSON report on stdout is the only channel that carries results.
* The log contains the operational events of the run. It never contains the
  content of an evidence file, a report or a secret.
* The GUI does not have to read it. If an operator wants to see it, the path
  is `<folder of meowsec.exe>/logs/meowsec.log`.
* The path never depends on the working directory of the process.
* The log file can be switched off with `MEOWSEC_LOG_FILE=0`; the log on
  stderr can be switched on with `MEOWSEC_LOG_STDERR=1`. **The GUI must not
  enable the latter**: the log lines would then be mixed with the progress
  lines on the same stream.
* If the log file cannot be created, the backend writes one line to stderr
  and continues; the exit codes and the report do not change.

---

## 10. The forensic integrity workflows

The four forensically relevant commands use the same `QProcess` mechanism.
Their JSON schemas are in [`API_CONTRACT.md`](API_CONTRACT.md) §8;
this section only lists what the GUI has to do differently.

| Command | The document | The exit code that is **not** an error |
| --- | --- | --- |
| `manifest <file>` | the manifest | 3 (the file is missing) |
| `custody <ledger> --event <type>` | the appended event | 6 (the chain is broken - the event was **not** written) |
| `custody-verify <ledger>` | the state of the chain | 6 (the chain is broken or the head differs from `--expect-hash`) |
| `verify --manifest <file>` | the verification report | 6 (the evidence changed, the manifest is invalid, the chain is broken) and 3 (the evidence is missing) |

### 10.1 Two states per evidence file

The GUI must keep **two** states per evidence file and never merge them:

| State | Set when | Cleared when |
| --- | --- | --- |
| `analysed` | `analyze` / `batch` returned 0 or 4 | the file is analysed again |
| `integrity_verified` | `verify` returned 0 | the file changed, the manifest is invalid, or the verification was never run |

A file that was only analysed is **not verified**. It is neither
*verified* nor *tampered*. The analysis report says nothing about the
integrity of the file.

### 10.2 The custody events

The GUI writes an event for every action that touches the evidence. The type
is free text; the usual values are:

| Type | When |
| --- | --- |
| `registered` | the manifest was created |
| `collected` | the evidence was acquired |
| `analysed` | a scan was run |
| `transferred` | the evidence was handed over |
| `verified` | a verification was performed |

When the chain is broken, the event is **not** written and the exit code is
6. The GUI shows the problems of the chain; it never tries to repair it -
the repair is a decision of the examiner.

---

## 11. What the GUI must never do

* **Never parse stderr as JSON.** stderr carries the progress and the
  diagnostics.
* **Never label a file "safe" because there was no finding.** A finding is
  an indicator that requires verification; the absence of findings never
  proves that a file is harmless. The `disclaimer` of the report says so.
* **Never treat `malformed` or `failed` of the format inspection as a
  verdict about the file.** It is a statement about the parser.
* **Never present `tool-unavailable` as a failed analysis.** The analysis of
  the file was complete; only the additional information is missing.
* **Never show a successful exit code as "the file is clean".** The exit
  code says that the analysis ran.
* **Never modify, extract or execute the analysed files.** The backend does
  not do that either.
* **Never build a shell command line.** Use `setArguments()`.
* **Never open the analysed file automatically.**
* **Never merge the stdout of two commands.** One process, one document.

---

## 11a. The two deep dives of phase M11

The backend offers two more commands since phase M11: `strings` and
`entropy`. They are **deep dives**: they examine exactly one file and they
do **not** run in the `batch` scan. The GUI calls them like every other
command, with `QProcess` and `setArguments()`.

| Command | The document | The schema version |
| --- | --- | --- |
| `strings <file>` | `meowsec-strings` | 1.0 |
| `entropy <file>` | `meowsec-entropy` | 1.0 |

The rules for the GUI are the same as for the other commands:

* the exit codes are the ones of the table in section 5.2 (0, 2, 3, 4, 5);
* **the exit code says nothing about the completeness**: the GUI reads the
  `status` of the document (`ok`, `partial`, `size-limit-exceeded`,
  `failed`), exactly as section 5.3 demands for the entries of a batch;
* the documents carry the key `document_type`, so that the GUI can tell the
  two new families apart from the analysis report;
* the two documents are **not** the analysis report: they have their own
  key set and their own schema version. A reader of the analysis report
  does not need a change.

The options of the two commands are the ones of the CLI reference, section
13 and 14. The GUI should expose them as they are; the ranges are checked
by the backend (a wrong value is a usage error with the exit code 2).

**The GUI must not classify the strings.** The backend reports the text of
a region, its offset and its encoding; it does **not** decide whether the
text is a URL, an IP address, a registry path, a command line or a
password. The same is true for the entropy: a high entropy is not an
encryption and a low entropy is not a safety certificate. The GUI shows the
indicator and lets the analyst decide.

The documents of the two commands are described in
[`API_CONTRACT.md`](API_CONTRACT.md), section 9.

---

## 11b. The deep dive of phase M12: `pe`

Since phase M12 the backend offers the command `pe`. Like the two commands
of phase M11 it is a **deep dive**: it examines exactly one file and it does
**not** run in the `batch` scan.

| Command | The document | The schema version |
| --- | --- | --- |
| `pe <file>` | `meowsec-pe` | 1.0 |

The rules for the GUI are the same:

* the exit codes are the ones of the table in section 5.2;
* **the exit code says nothing about the completeness**: the GUI reads the
  `status` of the document (`ok`, `partial`, `unsupported`, `malformed`,
  `size-limit-exceeded`, `tool-unavailable`, `failed`);
* the document carries the key `document_type`, so that the GUI can tell
  the family apart from the analysis report;
* the document has its own key set; a reader of the analysis report does
  not need a change.

**Two statuses are normal results and not errors.** `unsupported` means that
the file is not a PE image, `malformed` that the file is a damaged PE image.
Both are delivered with the exit code 0. A GUI that shows an error dialog for
every status that is not `ok` is wrong: the exit code is the only source for
the decision "the command failed".

**The GUI must not classify the anomalies.** The backend reports the
structural anomalies of the file with a code, a message and the values that
produced them. It does **not** decide whether an anomaly is malicious, and
the GUI must not turn the anomalies into a score, a colour scale or a
verdict. The same is true for the imports, the exports and the TLS
callbacks: they are observations of the file, and the backend never executes
the file, so it says nothing about its behaviour at runtime.

The document of the command is described in
[`API_CONTRACT.md`](API_CONTRACT.md), section 10.

---

## 11c. Bounded file carving (phase M15): `carve`

Since phase M15 the backend offers the `carve` deep dive (it never runs inside
`batch`).

| Command | The document | The schema version |
| --- | --- | --- |
| `carve <file>` (scan-only default) | `meowsec-carving` | 1.0 |
| `carve <file> --export <id\|all> --output-dir <dir>` | `meowsec-carving` | 1.0 |

Mandatory GUI rules for `carve`:

* **Scan-only first**: invoke `carve <file> --compact` without export flags so
  the analyst can inspect `candidates[]`, `validation_status`, `overlaps_earlier`,
  and `limitations[]` before writing anything to disk.
* **Explicit destination confirmation**: never invent a hidden or temporary
  `--output-dir`. Require the examiner to choose a destination directory
  explicitly; calling `--export`/`--export-all` without `--output-dir` (or vice
  versa) returns exit code `2` (`UsageError`).
* **Respect non-overwrite collisions**: if a destination file already exists,
  the backend preserves it (`CreateFileW(..., CREATE_NEW, ...)`) and returns
  exit code `4` (`PartialSuccess`) with `exports[].status == "already-exists"`.
  Show the collision clearly; never offer a silent force-overwrite.
* **Never execute or auto-open carved files and never auto-extract carved ZIPs.**
  Present each candidate's `validation_status`, `end_marker_found`, and
  `limitations[]` honestly: carving detects contiguous signatures only and
  cannot reliably reconstruct fragmented files.

See [`API_CONTRACT.md`](API_CONTRACT.md) §11 and
[`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md).

---

## 11d. Additive M13/M14 capabilities inside schema 1.1

M13 (Exiv2 image metadata) and M14 (MediaInfoLib audio/video inspection) integrate
into the existing `analyze` and `batch` schema `1.1` report without changing key
sets or exit codes:

* **Image metadata (M13)**: populates `results[].metadata` under deterministic
  precedence `ExifTool -> Exiv2 -> built-in` (`metadata.provider == "exiv2"`
  when the isolated `meowsec_exiv2_helper.exe` answers, using normalized keys
  such as `Camera.Make`, `Camera.Model`, `DateTime.Original`, `GPS.Latitude`).
  When displaying `dependencies[]` in a status panel, inspect `exiftool` and
  `exiv2` together (lookup by `name`, never by index): when optional ExifTool
  is absent, `dependencies[name=exiftool].message` reports ExifTool's own
  absence, while `dependencies[name=exiv2].available == true` confirms Exiv2
  is active for image EXIF/IPTC/XMP extraction.
* **Audio/video inspection (M14)**: populates `results[].format_extraction` with
  `engine: "mediainfo"`, `engine_version: "26.01"`, and bounded `general`,
  `stream_counts`, `video_streams[]`, `audio_streams[]`, `text_streams[]`, and
  `streaming` metadata from `meowsec_media_helper.exe`. Existing readers that
  dispatch on `format_extraction.engine` should add a `mediainfo` branch (see
  `example_06_format_inspection.cpp`) while keeping unknown-engine fallback.

---

## 12. Security recommendations for the GUI

* Show the full command line that was executed in a "details" area, so that
  the analyst can see what was analysed.
* Use absolute paths in the arguments. The report contains absolute paths
  as well; a relative path in the report would be ambiguous.
* Store the report of a case in the case folder, not in a temporary
  directory. The backend itself only writes into the history database
  (`%LOCALAPPDATA%\MeowSec\history.db`).
* Keep the portable folder read-only for the users of the application; the
  backend only writes into its `logs` directory and into the history
  database.
* The GUI runs the backend with the rights of the user. A backend that
  needs more rights runs in a separate, elevated step - never by starting
  the same executable with elevated rights for a routine analysis.

---

## 13. The examples

The ten example programs are in [`qt_examples/`](qt_examples/):

| Example | Shows |
| --- | --- |
| `example_01_launch.cpp` | finding the backend, running `version`, reading the exit code |
| `example_02_analyze.cpp` | analysing one file, reading the hashes, the verdict, the findings |
| `example_03_batch.cpp` | scanning a folder, reading the summary and the errors |
| `example_04_defensive_parsing.cpp` | one code path for the schema 1.0 and 1.1, unknown fields, unknown statuses |
| `example_05_error_handling.cpp` | the outcome model of section 5 |
| `example_06_format_inspection.cpp` | optional inspection of an archive (`libarchive`), PDF (`qpdf`), and audio/video (`mediainfo`) |
| `example_07_async_batch.cpp` | a long scan without a blocking wait: progress, cancellation, cleanup |
| `example_08_content_analysis.cpp` | deep dives `strings` (`meowsec-strings`) and `entropy` (`meowsec-entropy`) |
| `example_09_pe_inspection.cpp` | static PE inspection (`meowsec-pe`), treating `unsupported`/`malformed` as results |
| `example_10_carving.cpp` | bounded carving (`meowsec-carving`), scan-only default, explicit `--output-dir`, `already-exists` collision handling |

**Qt 6 is not installed in the build environment of the backend**, therefore
the examples were **source reviewed, not compiled**. They use nothing but
`Qt6::Core` and the standard library. The partner compiles them in the GUI
project; `docs/INTEGRATION_HANDOFF.md` §3 lists what has to be checked
there.

What *is* verified continuously in CTest is the **decision logic** of
`meowsec_client.h` and examples `01..10`: `tests/test_qt_decision_logic.cpp`
compiles the exact classification and defensive JSON readers with MSVC without
Qt and runs them against live `meowsec.exe` outputs across all document
families (`analyze` MediaInfo, `strings`, `entropy`, `pe`, `carve` scan-only /
export / collision, schema 1.0, and unknown engine/status inputs). The **Qt API
usage** itself remains source reviewed.
