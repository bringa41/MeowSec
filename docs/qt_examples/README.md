# MeowSec - Qt 6 integration examples

Ten small, self-contained programs that show how a Qt application talks to
the MeowSec backend with `QProcess`. They are console programs on purpose:
the integration is the topic, not a user interface. A real GUI uses the same
wrapper and the same rules.

| File | Shows |
| --- | --- |
| `meowsec_client.h` | the recommended wrapper: locating the backend, the argument passing, the separated streams, the exit code classification, the defensive parsing, the completeness of a scan (`scanCounts()`, `fileStatus()`) |
| `example_01_launch.cpp` | locating `meowsec.exe` next to the application, running `version`, reading the exit code |
| `example_02_analyze.cpp` | analysing one file, reading the hashes, the verdict and the findings |
| `example_03_batch.cpp` | scanning a folder, reading the summary and the errors |
| `example_04_defensive_parsing.cpp` | reading a report of the schema 1.0 **and** of the schema 1.1 with one code path, tolerating unknown fields and unknown status values |
| `example_05_error_handling.cpp` | telling the five outcomes apart: a report with an error inside, a launch failure, a non zero exit code, invalid JSON, a timeout |
| `example_06_format_inspection.cpp` | showing the result of the optional format inspection of an archive (`libarchive`), a PDF document (`qpdf`), and an audio/video container (`mediainfo`) |
| `example_07_async_batch.cpp` | a long scan without a blocking wait: the progress from stderr, the cancellation, the cleanup |
| `example_08_content_analysis.cpp` | running `strings` (`meowsec-strings`) and `entropy` (`meowsec-entropy`) deep dives defensively |
| `example_09_pe_inspection.cpp` | running `pe` (`meowsec-pe`) static PE inspection and handling `unsupported`/`malformed` without treating them as crashes |
| `example_10_carving.cpp` | running `carve` (`meowsec-carving`) scan-only by default, explicit `--output-dir` opt-in export, and `already-exists` non-overwrite collision handling |

## Building

Qt 6 is **not installed in the build environment of the backend**, therefore
the examples were **source reviewed, not compiled**. They use nothing but
`Qt6::Core` and the C++ standard library.

What *was* verified here: the **decision logic** of the examples — exit-code
classification, defensive JSON parsing, `document_type` routing, MediaInfo
format inspection, `strings`/`entropy`, `pe`, and `carve` (scan-only, export,
and collision) — is compiled and executed continuously as the CTest suite
`test_qt_decision_logic` (`tests/test_qt_decision_logic.cpp`) against live
`meowsec.exe` JSON outputs. The **Qt API usage** itself (class names, signal
signatures, moc requirements) remains source-reviewed only.

On a machine with Qt 6:

```powershell
cmake -S docs\qt_examples -B build-qt -G "Visual Studio 17 2022" -A x64
cmake --build build-qt --config Release
```

The examples look for `meowsec.exe` next to their own executable. For a test
run, copy the portable folder of the backend next to them:

```powershell
Copy-Item dist\MeowSec-Release\*.exe, dist\MeowSec-Release\*.dll build-qt\Release\ -Force
Copy-Item -Recurse dist\MeowSec-Release\resources build-qt\Release\ -Force
```

## Running

```powershell
build-qt\Release\example_01_launch.exe
build-qt\Release\example_02_analyze.exe "C:\Evidence\sample.zip"
build-qt\Release\example_04_defensive_parsing.exe "C:\Evidence\sample.zip"
build-qt\Release\example_06_format_inspection.exe "C:\Evidence\document.pdf"
```

## The rules the examples follow

1. **The backend is found relative to the application**, never through
   `PATH` and never relative to the working directory.
2. **The arguments are passed with `setArguments()`**. There is no shell, so
   a path with spaces, a Unicode path or a path with a quote in it needs no
   quoting at all.
3. **stdout and stderr stay apart.** stdout is exactly one JSON document;
   stderr carries the progress lines and the diagnostics. They are never
   joined.
4. **The exit code decides the reaction**, the JSON decides the content. But
   the exit code 0 of a scan does **not** mean that every file was read
   completely: read `summary.files_partial`, `summary.files_failed` and the
   status of every entry (`scanCounts()`, `fileStatus()` in the wrapper).
   See [`../QT_INTEGRATION.md`](../QT_INTEGRATION.md) §5.3.
5. **Every field is read defensively**: a missing key is not an error, an
   unknown value is shown instead of being hidden.
6. **A long operation runs asynchronously**; the GUI never blocks on
   `waitForFinished()` for a scan of a folder.
