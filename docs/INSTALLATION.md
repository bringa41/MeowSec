# MeowSec - installation and deployment

This document describes how to obtain MeowSec, what a complete installation
looks like, where the program looks for its resources and what happens when
something is missing.

Related documents:

* [`USER_GUIDE.md`](USER_GUIDE.md) - the guided tour
* [`LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md) - what the program cannot do
* [`INTEGRATION_HANDOFF.md`](INTEGRATION_HANDOFF.md) - the deployment of the backend next to a GUI

---

## 1. What MeowSec is delivered as

MeowSec is a **portable folder**. It is:

* **not** a single-file executable - the folder contains the backend, three
  isolated helper processes (`pdf`, `exiv2`, `media`), 20 runtime libraries
  (17 dependency DLLs + 3 Visual C++ runtime DLLs) and two resource folders;
* **not** an installer - nothing is registered, nothing is written into the
  registry, no service is created;
* **not** self-updating - there is no update mechanism and no signature on
  the package.

Copy the folder, verify the manifest, start the program. The folder can be
copied to a removable medium and used from there, as long as the whole
folder is copied.

---

## 2. The supported environment

| | |
| --- | --- |
| Operating system | Windows 11, 64 bit (the package was built and verified on build 26200) |
| Privileges | a normal user account is sufficient; no administrator rights are needed |
| Disk space | about 35 MiB for the folder, plus the space for the reports and the history database |
| Runtime dependencies | none outside the folder - the Visual C++ runtime is bundled |

The backend was verified on this machine: Windows 11 (build 26200.9711),
MSVC 19.44.35207, Windows SDK 10.0.26100.0, CMake 4.2.3, vcpkg with the
triplet `x64-windows`.

---

## 3. The layout of the folder

```
MeowSec-Release\
  meowsec.exe                    the backend (MIT; the only program the examiner starts)
  meowsec_pdf_helper.exe         the helper process of the PDF engine (QPDF, Apache-2.0/MIT)
  meowsec_exiv2_helper.exe       the helper process of the Exiv2 image metadata engine (GPL-2.0-or-later)
  meowsec_media_helper.exe       the helper process of the MediaInfo audio/video engine (BSD-2-Clause)
  *.dll                          the runtime libraries (20 files: 17 dependency DLLs + 3 MSVC runtime DLLs)
  resources\                     the data files of the engines
    magic\magic.mgc              the database of the file type engine
    yara_rules\*.yar             the YARA rules
  tools\                         the optional external tools (may stay empty)
  logs\                          the log file of the backend (created on the run)
  LICENSES\                      the licence notice of every bundled component (22 files)
  DEPENDENCIES.txt               the inventory of the dependencies
  RELEASE_NOTES.txt              the content and the limits of the package
  README.txt                     the quick start for the user
  MANIFEST.sha256                the SHA-256 of every file of the package (53 entries)
```

The current package: **54 files, 33.90 MiB (35,551,225 bytes), version 0.1.0**. Building from source
requires `-DVCPKG_OVERLAY_PORTS=<repo>/third_party/ports` (handled automatically
by `scripts/build.ps1`) so vcpkg resolves Exiv2 0.28.9 from the scoped overlay.

### 3.1 The rule that matters

> **The DLLs and the resource folders have to stay exactly where they are.**
> The Windows loader searches the folder of the executable first, and
> MeowSec resolves the magic database, the YARA rules and the helper
> process **relative to its own executable**.

Consequences:

* moving the DLLs into a `runtime\` subfolder breaks the program (the
  process dies with `STATUS_DLL_NOT_FOUND`);
* moving `resources\magic\magic.mgc` breaks the file type identification
  (the built-in signature table takes over and the report says so);
* renaming `meowsec_pdf_helper.exe` disables the PDF inspection (the
  backend looks for that exact name and nothing else);
* the working directory of the process is irrelevant for the resources - it
  is only relevant for the relative paths in the arguments.

---

## 4. The executables and the runtime libraries

| File | Needed by | If it is missing |
| --- | --- | --- |
| `meowsec.exe` | everything | the program does not exist |
| `meowsec_pdf_helper.exe` | the PDF inspection | the PDF inspection reports `tool-unavailable`; the analysis of every other file is complete and the exit code stays 0 |
| `meowsec_exiv2_helper.exe` | image EXIF/IPTC/XMP metadata (Exiv2 0.28.9, GPL-2.0-or-later) | Exiv2 reports unavailable and `analyze`/`batch` falls back to the built-in metadata reader; exit code stays 0 |
| `exiv2.dll`, `libexpat.dll` | the Exiv2 helper only | Exiv2 reports `tool-unavailable` and metadata falls back to the built-in reader |
| `meowsec_media_helper.exe` | audio/video container & stream inspection (MediaInfoLib 26.01, BSD-2-Clause) | `format_extraction` reports `tool-unavailable`; the rest of the analysis is complete and exit code stays 0 |
| `mediainfo.dll`, `tinyxml2.dll` | the MediaInfo helper only | `format_extraction` reports `tool-unavailable`; exit code stays 0 |
| `archive.dll`, `bz2.dll`, `liblzma.dll`, `lz4.dll`, `zlib1.dll`, `zstd.dll` | the archive engine | the process dies immediately with the exit code 3221225781 |
| `magic-1.dll`, `tre.dll` | the file type engine | the process dies immediately with the exit code 3221225781 |
| `libcrypto-3-x64.dll` | the YARA engine (OpenSSL is its runtime) | the process dies immediately with the exit code 3221225781 |
| `pe-parse.dll` | the PE deep-dive engine (`pe` command) | the process dies immediately with the exit code 3221225781 |
| `sqlite3.dll` | the investigation history | the process dies immediately with the exit code 3221225781 |
| `qpdf30.dll` | the PDF helper only | the PDF inspection reports `tool-unavailable` |
| `jpeg62.dll` | the PDF helper only (libjpeg-turbo) | the PDF inspection reports `tool-unavailable` |
| `MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll` | the Visual C++ runtime of all executables | the process dies immediately with the exit code 3221225781 |

**An exit code outside 0..6 is always a deployment failure.** The process
died before it could do any work - in the measured case because a runtime
library was missing. It is never a verdict about the analysed file.

The Visual C++ runtime is bundled so that the package starts on a machine
on which the redistributable is not installed. A deployment that leaves the
three `*.140*.dll` out instead needs the *Microsoft Visual C++ 2015-2022
Redistributable (x64)* to be installed on the machine.

---

## 5. The resources

### 5.1 The magic database

`resources\magic\magic.mgc` is the database of the file type engine
(libmagic 5.46). The path is fixed by the implementation: the file is
resolved relative to `meowsec.exe` and never relative to the working
directory, and a globally installed database of the system is never used.

Without the database the program continues: the built-in signature table
identifies the common formats, and the `dependencies` section of the report
names the fallback explicitly.

### 5.2 The YARA rules

The rules are looked up in this order:

1. `<folder of meowsec.exe>\resources\yara_rules\*.yar`
2. `<folder of meowsec.exe>\yara_rules\*.yar`

There is **no** path of the build machine in the released binary and there
is **no** fallback to the current working directory: a directory of rules
that lies in the evidence would let the evidence decide which rules the tool
applies.

A package without a rule directory loads no YARA rules and says so in the
report (`yara.available: false` in the `dependencies` section and a
corresponding warning). The eleven heuristic rules of MeowSec still work;
they are the `builtin-rules` findings.

### 5.3 The helper process of the PDF engine

`meowsec_pdf_helper.exe` must be **next to** `meowsec.exe`; the name is
fixed. The backend checks the deployment of the helper before it starts it,
so that the Windows loader cannot show a modal dialog for a missing
library.

The helper runs with a hard limit of 30 seconds, accepts at most 64 MiB of
document and at most 4 MiB of output. It never renders a document, never
writes a copy of it and never writes to the evidence.

### 5.4 The optional external tools

`tools\` next to the executable is searched first, the PATH of the system
second:

| Tool | Use | Without it |
| --- | --- | --- |
| `exiftool.exe` | the extraction of EXIF, XMP and document properties | the built-in metadata reader is used and the report names the fallback (`metadata.provider: "builtin"`) and states that the full extraction was **not** performed |
| `yara.exe` | the YARA command line tool | not needed: the YARA engine is linked into `meowsec.exe` |

Neither tool is part of the release. `tools\README.txt` explains the
convention; the folder may stay empty.

---

## 6. Where MeowSec writes

| What | Where | Can it be changed? |
| --- | --- | --- |
| the log file | `logs\meowsec.log` next to the executable | `MEOWSEC_LOG_DIR`, `MEOWSEC_LOG_FILE=0` |
| the investigation history | `%LOCALAPPDATA%\MeowSec\history.db` | `--history-db`, `MEOWSEC_HISTORY_DB` |
| the report | stdout, or the file of `--output` | the argument decides |

The program writes **nothing else** and never writes into the folder of the
evidence. If the log directory cannot be created (a read-only installation),
the program writes one line to stderr and continues; the report and the
exit code are not affected.

---

## 7. Verify the manifest of the installation

`MANIFEST.sha256` covers every file of the package except itself. The lines
are `<sha256>  <relative path>`, with the path relative to the folder of
the manifest and a forward slash as the separator.

```powershell
cd C:\Tools\MeowSec-Release
Get-Content MANIFEST.sha256 | ForEach-Object {
    $parts = $_ -split '  ', 2
    $actual = (Get-FileHash -LiteralPath $parts[1] -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $parts[0]) { "damaged: $($parts[1])" }
}
```

The script prints nothing when the installation is intact. `scripts\verify-release.py`
performs the same check together with the whole deployment matrix (73
checks) and is the tool to use when a release folder is delivered to a
third party.

---

## 8. Paths with spaces and Unicode characters

MeowSec converts the wide arguments of Windows to UTF-8 itself; there is no
encoding step in the console and no dependency on the code page of the
system.

```powershell
meowsec.exe analyze "C:\Cases\case 7\datei mit ümlaut.txt"
```

The path arrives in the report unchanged, in UTF-8, and the JSON document
on stdout is UTF-8 without a byte order mark. This was verified with paths
that contain spaces, umlauts, quotes, ampersands and parentheses.

Two practical notes:

* In PowerShell, put the path in double quotes; a path that contains `$` or
  a backtick has to be quoted as well.
* There is no `--` separator in the parser: a file whose **name** starts
  with a dash cannot be addressed directly (the parser reports
  `unknown option`). Use the short path (the 8.3 name) or rename the file.

---

## 9. The licensing position of the package

The package bundles third-party components; every licence notice is in the
`LICENSES` folder and the inventory is in `DEPENDENCIES.txt`.

| Component | Licence | How it is used |
| --- | --- | --- |
| MeowSec | MIT | the program itself |
| SQLite | public domain | linked (`sqlite3.dll`) |
| libyara | BSD-3-Clause | statically linked |
| nlohmann/json | MIT | header only |
| spdlog | MIT | header only |
| libarchive (+ bzip2, xz, lz4, zstd, zlib) | BSD-2-Clause / public domain / 0BSD / BSD-3-Clause / Zlib | linked (`archive.dll` and its runtime) |
| libmagic (+ TRE) | BSD-2-Clause | linked (`magic-1.dll`, `tre.dll`) |
| OpenSSL | Apache-2.0 | runtime of libyara (`libcrypto-3-x64.dll`) |
| QPDF (+ libjpeg-turbo) | Apache-2.0 AND MIT | **only** in `meowsec_pdf_helper.exe` |
| **Microsoft Visual C++ runtime** | the terms of Microsoft Visual Studio | bundled (`MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`) |

**No copyleft component is linked or bundled.** ExifTool and the YARA
command line tool are not part of the package.

**The redistribution terms of the bundled Visual C++ runtime have not been
confirmed by a legal review.** The notice in `LICENSES\msvc-runtime.txt`
names the document and the URL of the terms and deliberately does not
reproduce a text that is not available offline. Before the package is
distributed outside the organisation, that position has to be confirmed by
the party that releases it. An alternative that avoids the question
altogether is to build the package without the runtime
(`scripts\package-release.ps1 -WithoutRuntime`) and to require the
*Microsoft Visual C++ 2015-2022 Redistributable (x64)* on the target
machine.

---

## 10. Common deployment failures

| Symptom | Cause | What to do |
| --- | --- | --- |
| the window closes immediately, the exit code is 3221225781 | a runtime library is missing next to `meowsec.exe` | copy the complete folder again; the check of §7 shows which file is missing |
| `meowsec: the folder '...' does not exist` | the path is wrong or the folder was not extracted completely | check the path |
| every file is reported with the type `unknown` and the source `magic` | the magic database is missing | copy `resources\magic\magic.mgc` back |
| the report says that no YARA rules were loaded | the rule directory is missing | copy `resources\yara_rules` back |
| the PDF inspection reports `tool-unavailable` | the helper or one of its libraries is missing | copy `meowsec_pdf_helper.exe` and `qpdf30.dll` back |
| the report is complete but the exit code is 4 and stderr says that the history could not be stored | the history database could not be opened | run `meowsec history --recover` or point `--history-db` / `MEOWSEC_HISTORY_DB` to a writable file |
| `logs\meowsec.log` does not appear | the folder is read-only | the program continues; set `MEOWSEC_LOG_DIR` to a writable location if the log is needed |
