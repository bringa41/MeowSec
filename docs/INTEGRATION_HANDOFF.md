# MeowSec - the integration handoff for the GUI partner

This is the short checklist for the team that builds the Qt 6 front end. It
says, for every point of the integration, **who verified it and how**, and
what is still open.

* The contract: [`QT_INTEGRATION.md`](QT_INTEGRATION.md)
* The commands: [`CLI_REFERENCE.md`](CLI_REFERENCE.md)
* The code: [`qt_examples/`](qt_examples/)

---

## 1. What the backend guarantees (verified here)

| # | The guarantee | How it was verified |
| --- | --- | --- |
| B1 | stdout carries exactly one JSON document, stderr never does | the logger has no stdout sink (`src/core/logging.cpp`), checked by the test suite of the logging |
| B1a | **the presence of a report is decided by the stdout, not by the exit code** | verified with V2 (exit 3, empty stdout) and V9b (exit 3, a valid report) |
| B2 | the exit codes are 0, 1, 2, 3, 4, 5, 6 as documented | `include/meowsec/cli_options.hpp`, `src/cli/main.cpp`, checked by `tests/test_cli_contract.cpp` |
| B3 | `--output` writes the same document as stdout | the file was compared field by field with the stdout of the same run: no difference |
| B4 | a Unicode path, a path with spaces and a path with a quote work | real runs with such paths (§2) and `scripts/verify-release.py` |
| B5 | the arguments are never interpreted by a shell | the backend uses `wmain` and reads `argv` directly; there is no shell anywhere in the code |
| B6 | `analyze`/`batch` keep schema 1.1 (unchanged key set); `strings`, `entropy`, `pe`, `carve` and integrity commands use schema 1.0 with `document_type` | `src/reporting/report_generator.cpp`, `tests/test_report_generator.cpp`, `tests/test_cli_contract.cpp`, `tests/test_qt_decision_logic.cpp` |
| B7 | `format_extraction` covers `libarchive`, `qpdf`, and `mediainfo`, is omitted when no engine applies, and is `null` in `result` when nothing was extracted | `tests/test_format_integration.cpp`, `tests/test_media_inspector.cpp` |
| B8 | analysis never modifies, executes, or extracts files; `carve` is scan-only by default, requires explicit `--output-dir`, never overwrites (`CREATE_NEW`), and never extracts carved ZIPs | `tests/test_carver.cpp`, `scripts/verify-release.py`, forensic validation matrix N-01..N-06 |
| B9 | the exit code 6 means "the verification found a discrepancy", not "the program failed" | `src/cli/main.cpp`, `tests/test_forensic_integrity.cpp` |
| B10 | missing `meowsec_pdf_helper.exe`, `meowsec_media_helper.exe`, or `meowsec_exiv2_helper.exe` degrades cleanly with exit code 0 | `src/platform/pe_imports.cpp`, `tests/test_pe_imports.cpp`, `tests/test_exiv2_provider.cpp`, `tests/test_media_inspector.cpp`, `scripts/verify-release.py` |
| B11 | an exit code outside 0..6 always means that the process died before it could work | measured with a portable folder without a runtime library (V25) |
| B12 | `batch` never invokes deep-dive engines (`strings`, `entropy`, `pe`, `carve`) by default | `tests/test_cli_contract.cpp`, forensic validation matrix N-07 |

The automatic test suite of the backend is **33 suites, 2,693 checks, 100 % passing** (see
[`RELEASE_REPORT.md`](RELEASE_REPORT.md) §7).

---

## 2. What was verified against the real command line

Every item was executed with the release build of the backend
(`build/Release/meowsec.exe`) on Windows 11.

| # | The check | The result |
| --- | --- | --- |
| V1 | `analyze` of a readable file | exit 0, valid JSON on stdout, empty stderr |
| V2 | `analyze` of a missing file | exit 3, **empty stdout**, the message on stderr |
| V3 | `analyze` with an unknown option | exit 2, **empty stdout**, the message on stderr |
| V4 | `analyze` with no target | exit 2, `the 'analyze' command requires a file path` |
| V5 | `analyze` of a path with spaces | exit 0, the path is in the report unchanged |
| V6 | `analyze` of a path with Unicode characters | exit 0, the path is in the report unchanged, UTF-8 |
| V7 | `batch` of a folder | exit 0, one progress line per file on stderr |
| V8 | `batch` with `--max-files 2` of 5 files | exit 4, the report has `truncated: true` |
| V9 | `batch` of a missing folder | exit 3, empty stdout |
| V9b | `analyze` of a directory (an existing target that cannot be analysed) | exit 3, **stdout holds a valid report** with `results[0].status: "failed"` and a `status_message` |
| V9c | `analyze` of a file that exists but cannot be read (it is held open by another process) | exit 4, **stdout holds a valid report** with `results[0].status: "partial"` and the message "cannot open file for reading" |
| V9d | `batch` of a folder in which one file cannot be read completely | exit **0**, **stdout holds a valid report** with `summary.files_partial: 1` and the entry of that file with the status `partial`. **The exit code alone does not tell whether every file was analysed**: the GUI has to read `summary.files_partial`, `summary.files_failed` and the status of every entry (the open finding F-5, see [`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) §4) |
| V10 | `analyze --output file.json` | the file and stdout carry the same document |
| V11 | `analyze` of a ZIP archive | `format_extraction` with `engine: "libarchive"`, `status: "ok"` |
| V12 | `analyze` of a PDF | `format_extraction` with `engine: "qpdf"`, `status: "ok"` |
| V13 | `analyze` of a JPEG | **no** `format_extraction` key at all |
| V14 | `manifest`, `custody`, `custody-verify`, `verify`, `timeline` | each one writes its own document with the schema 1.0 |
| V15 | `verify` of a tampered copy | exit 6, a valid report with `status: "changed"` |
| V16 | `custody-verify` of an intact ledger | exit 0, `custody_chain.status: "ok"` |
| V17 | `deps` | exit 0, all nine dependencies (`exiftool`, `exiv2`, `libmagic`, `yara`, `libarchive`, `pe-parse`, `qpdf`, `mediainfo`, `sqlite`) with their real state |
| V18 | `version` | exit 0, schema 1.0 with preserved M0 + additive M7–M15 `features[]` tags |
| V19 | the stdout of a failing command is empty | confirmed for the exit code 2 and for the "target does not exist" case of the exit code 3 (see V9b for the other case) |
| V20 | the progress lines stay on stderr | confirmed during a folder scan |
| V21 | a path with a quote and a path with `&` and parentheses | exit 0, the path arrives unchanged |
| V22 | a file whose name starts with a dash | exit 2, `unknown option '-name'` - there is no `--` separator (a known limitation, see the CLI reference §2.2) |
| V23 | a portable folder **without** `meowsec_pdf_helper.exe` | exit 0, `format_extraction.status: "tool-unavailable"`, the analysis itself is complete |
| V24 | the same folder **with** the helper | exit 0, `format_extraction.status: "ok"`, `engine: "qpdf"` |
| V25 | a portable folder **without** `magic-1.dll` | the process dies with the exit code **3221225781** (`STATUS_DLL_NOT_FOUND`), stdout is empty - a deployment failure, not a verdict of the backend |
| V26 | the worst case of the report size | 50 archives with 1000 entries of 512 control characters produce **143.2 MiB** of stdout in 3.0 s |
| V27 | a forged report of the schema 1.0 (without `format_extraction`) | it is read with the same code path; the key is simply absent |
| V28 | a forged report with an unknown field and an unknown status | the field is ignored, the status is read as an unknown string |
| V29 | `analyze` with a history database that cannot be opened | exit 4, **the report is complete** on stdout, the reason is on stderr - the exit code 4 does not mean that the analysis was incomplete |
| V30 | the decision logic of the Qt examples (`meowsec_client.h` + examples `01..10`) | compiled and verified in CTest suite `test_qt_decision_logic` against live `meowsec.exe` JSON outputs (MediaInfo, `strings`, `entropy`, `pe`, `carve` scan-only/export/collision, schema 1.0, unknown engine/status) |
| V31 | `strings` and `entropy` (phase M11) | exit 0, `meowsec-strings` / `meowsec-entropy` (schema 1.0); truncation/limits reported via `status` (`partial`, `size-limit-exceeded`) |
| V32 | `pe` and built-in PE metadata (phase M12 / M12.1) | exit 0, `meowsec-pe` (schema 1.0); non-PE is `unsupported`, damaged PE is `malformed` (exit 0); `analyze` populates `PE.*` metadata under schema 1.1 |
| V33 | Exiv2 image metadata helper (phase M13) | `analyze` on EXIF JPEG populates normalized `Camera.*`/`EXIF.*` fields (`metadata.provider: "exiv2"`); missing helper falls back to `builtin` with exit 0 |
| V34 | MediaInfo audio/video helper (phase M14) | `analyze` on WAV/MP4/AVI populates `format_extraction` (`engine: "mediainfo"`, `engine_version: "26.01"`); missing helper returns `tool-unavailable` with exit 0 |
| V35 | `carve` bounded carving (phase M15) | scan-only default writes nothing (exit 0, `meowsec-carving` schema 1.0); export without `--output-dir` exits 2; export writes verified files without extracting ZIPs (exit 0); existing-file collision exits 4 with `already-exists` |

The exact commands are listed in the final report of phase 1.

---

## 3. What the partner has to verify (GUI pending)

These points cannot be verified here, because there is no Qt code in this
workspace. They are the acceptance criteria of the integration.

| # | The check | How | Expected |
| --- | --- | --- | --- |
| P1 | the ten examples compile | `cmake -S docs/qt_examples -B build-qt -G "Visual Studio 17 2022" -A x64` with Qt 6 | no error, no warning |
| P2 | the wrapper runs the backend | `example_01_launch.exe` | the version document, exit code 0 |
| P3 | a Unicode path survives the round trip | `example_02_analyze.exe "<a path with ümlaut>"` | the path in the report is the path that was selected |
| P4 | a path with spaces survives the round trip | `example_02_analyze.exe "C:\Cases\case 7\file name.bin"` | same |
| P5 | the two streams do not mix | read `readyReadStandardOutput` and `readyReadStandardError` separately | the stdout buffer contains only JSON |
| P6 | a missing backend is recognised | call `Client::locateExecutable()` with a wrong directory and start the process | `Outcome::LaunchFailed`, no crash |
| P7 | a large answer is handled | run `example_03_batch.exe` against a folder with many archives | the interface stays responsive, the memory stays bounded |
| P8 | the cancellation works | press the cancel button during `example_07_async_batch.exe` | the process ends, the interface stays usable |
| P9 | the window can be closed during a scan | close the window during a scan | the backend is terminated, no `meowsec.exe` stays in the task manager |
| P10 | the report of the schema 1.0 is still readable | feed a stored report of the schema 1.0 into `example_04_defensive_parsing.cpp` | no crash, the fields are read |
| P11 | an unknown field does not break the GUI | add a field to a copy of a report | the GUI ignores it |
| P12 | an unknown status does not break the GUI | change `status` to `something-new` in a copy of a report | the GUI shows "unknown", never a success |
| P13 | the GUI never shows "safe" | inspect the wording of the verdict column | no "safe", no "clean", no "malware detected" without an indicator |
| P14 | the missing optional tools are visible | run on a machine without ExifTool | the interface shows the fallback of the metadata provider |
| P15 | the deployment is complete | deploy the portable folder and start the GUI | every engine is available; `deps` shows the state |

---

## 4. The deployment of the backend

The release is a **portable folder**. Nothing is installed, nothing is
written into the registry and nothing depends on the development environment
of the builder. The folder is produced by `scripts/package-release.ps1` and
verified by `scripts/verify-release.py`.

### 4.1 The layout of the folder

```
MeowSec-Release\
  meowsec.exe                    the backend (MIT)
  meowsec_pdf_helper.exe         the helper of the PDF engine (Apache-2.0/MIT)
  meowsec_exiv2_helper.exe       the helper of the Exiv2 image metadata engine (GPL-2.0-or-later)
  meowsec_media_helper.exe       the helper of the MediaInfo audio/video engine (BSD-2-Clause)
  *.dll                          the runtime libraries (20 files: 17 dependency DLLs + 3 MSVC runtime DLLs)
  resources\magic\magic.mgc      the database of the file type engine
  resources\yara_rules\*.yar     the YARA rules
  tools\                         the optional external tools (may stay empty)
  logs\                          the log file (created on the run)
  LICENSES\                      the licence notice of every dependency
  DEPENDENCIES.txt               the inventory of the dependencies
  RELEASE_NOTES.txt              the content and the limits of the package
  README.txt                     the quick start for the user
  MANIFEST.sha256                the checksum of every file
```

### 4.2 The contract of the paths

| What | Where it is | Consequence for the GUI |
| --- | --- | --- |
| the backend | `<folder>\meowsec.exe` | the GUI finds it **next to its own executable** |
| the helper executables | `<folder>\meowsec_pdf_helper.exe`, `<folder>\meowsec_exiv2_helper.exe`, `<folder>\meowsec_media_helper.exe` | all three must sit next to `meowsec.exe`; their names are fixed and resolved relative to `meowsec.exe` |
| the runtime libraries | `<folder>\*.dll` | they have to be next to the executable: the Windows loader searches the folder of the executable first. A `runtime\` subfolder would **not** be found. |
| the database of libmagic | `<folder>\resources\magic\magic.mgc` | the path is fixed by the implementation; the file may not be moved |
| the YARA rules | `<folder>\resources\yara_rules\*.yar` | the backend looks at `resources\yara_rules` next to the executable and then at `yara_rules` next to the executable. There is **no** path of the build machine and **no** fallback to the working directory in the released build (finding F-7): a package without a rule directory loads no rules and says so in the report |
| the log file | `<folder>\logs\meowsec.log` | the backend creates the folder; when it may not be written to, the backend writes one line to stderr and continues |
| the history database | `%LOCALAPPDATA%\MeowSec\history.db` | shared between the applications of the user; `--history-db` and `MEOWSEC_HISTORY_DB` change it |
| the optional tools | `<folder>\tools\` and then the PATH | `exiftool.exe` and `yara.exe` are looked up there; the YARA engine is linked into the backend and never needed |

### 4.3 The working directory of the backend

The backend resolves the magic database, the YARA rules, and all three helper
executables (`meowsec_pdf_helper.exe`, `meowsec_exiv2_helper.exe`,
`meowsec_media_helper.exe`) **relative to its own executable**, not relative
to the working directory.
The GUI should nevertheless set the working directory of the process to the
folder of the backend, so that a relative path in the arguments means what
the examiner expects:

```cpp
process.setWorkingDirectory(QFileInfo(meowsecExecutable).absolutePath());
```

The document of the integration contract is
[`QT_INTEGRATION.md`](QT_INTEGRATION.md), section 2.

### 4.4 The files of a complete deployment

A deployment is complete when these files are there:

```
meowsec.exe
meowsec_pdf_helper.exe
meowsec_exiv2_helper.exe
meowsec_media_helper.exe
archive.dll  bz2.dll  exiv2.dll  jpeg62.dll  libcrypto-3-x64.dll
libexpat.dll  liblzma.dll  lz4.dll  magic-1.dll  mediainfo.dll
pe-parse.dll  qpdf30.dll  sqlite3.dll  tinyxml2.dll  tre.dll
zlib1.dll  zstd.dll  MSVCP140.dll  VCRUNTIME140.dll  VCRUNTIME140_1.dll
resources\magic\magic.mgc
resources\yara_rules\*.yar
```

* The three `*.140*.dll` are the runtime of the Microsoft Visual C++
  toolchain. It is bundled so that the package starts on a machine without
  the redistributable. A deployment that leaves them out needs the
  "Microsoft Visual C++ 2015-2022 Redistributable (x64)".
* `qpdf30.dll` and `jpeg62.dll` are only used by `meowsec_pdf_helper.exe`;
  `exiv2.dll` and `libexpat.dll` are only used by `meowsec_exiv2_helper.exe`;
  `mediainfo.dll` and `tinyxml2.dll` are only used by
  `meowsec_media_helper.exe`. Without a helper or its DLLs, PDF/MediaInfo
  inspection reports `tool-unavailable` and image metadata falls back along
  `ExifTool -> Exiv2 -> built-in` — exit code stays `0` and other analyses are
  unaffected.
* The package contains **no** `.lib`, `.pdb`, object file, build cache, test
  executable or development log. The packaging script proves it.

### 4.5 How the GUI finds the backend

The portable folder is deployed **next to the GUI executable**, in the same
directory or in a subdirectory that the GUI knows. The recommended layout:

```
<application>\
  MeowSec.exe                  the GUI of the partner
  meowsec.exe                  the backend
  meowsec_pdf_helper.exe       PDF helper (QPDF)
  meowsec_exiv2_helper.exe     image metadata helper (Exiv2, GPL-2.0-or-later)
  meowsec_media_helper.exe     audio/video helper (MediaInfoLib)
  *.dll                        all 20 bundled runtime DLLs
  resources\...
```

The GUI resolves the path itself and does not rely on the PATH of the system:

```cpp
const QString backend = QDir(QCoreApplication::applicationDirPath())
                             .filePath(QStringLiteral("meowsec.exe"));
```

If the partner prefers a subdirectory, the path is a configuration value of
the GUI; the backend itself never looks for its own folder.

### 4.6 The checks of the package

`MANIFEST.sha256` covers every file of the package except itself. The lines
are `<sha256>  <relative path>` with the paths relative to the folder of the
manifest and the slashes of a forward slash. The GUI may verify it before it
starts the backend, for example to detect a damaged installation:

```powershell
# in the folder of the package
Get-Content MANIFEST.sha256 | ForEach-Object {
    $parts = $_ -split '  ', 2
    $actual = (Get-FileHash -LiteralPath $parts[1] -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $parts[0]) { Write-Host "damaged: $($parts[1])" }
}
```

`scripts/verify-release.py <package folder>` runs the same check together
with the whole deployment matrix (111 checks).

---

## 5. The questions that are still open

| Question | Who answers it |
| --- | --- |
| Where does the GUI store the report of a case? | the partner (the backend does not decide this) |
| Does the GUI offer the chain of custody to the examiner as an editable list, or does it write the events itself? | the partner; the backend only appends events |
| Should the GUI show the `dependencies` section in every report or only when something is missing? | the partner; the contract requires that a missing tool is visible |
| Does the GUI need a command that the backend does not have (for example a "scan the whole disk")? | the owner; such a command would be a change to the backend and is out of the scope of phase 1 |
| Should the GUI write the history into the case folder instead of the shared database? | the owner; `--history-db` makes both possible without a change to the code |

---

## 6. The boundaries of this phase

* No feature of the backend was added or changed.
* The public JSON contract, the exit codes and the dependency list are
  unchanged.
* The backend contains no Qt code and no Qt dependency.
* The source of the GUI was not touched; it is not part of this repository.
* The examples are a reference implementation, not a library that the partner
  has to adopt.
* **The package contains the backend only.** There is no GUI in this
  workspace and none was faked: the partner adds its own executable and its
  own runtime libraries to the same folder.
