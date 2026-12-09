<div align="center">
  <img src="docs/images/meowsec-icon.png" alt="MeowSec 98 Logo" width="96" />
  <h1>MeowSec 98</h1>
  <p><strong>Cozy Retro-Cute Digital Forensics &amp; File Analysis Desktop App + C++23 Read-Only Engine</strong></p>
  <p><em>Investigating suspicious files, one meow at a time.</em></p>
</div>

> [!WARNING]
> **Under construction.** If you're here to judge unfinished code instead of appreciating the cozy pastel-goth forensics vibe, kindly close the tab. I have a life.

## About MeowSec 98

**MeowSec 98** is a standalone **Windows 11 Digital Forensics & File Analysis Desktop App** wrapped in a nostalgic, cozy pastel-goth **Retro 98 OS** aesthetic — powered by a strictly **read-only C++23 forensic engine**.

Whether you are triaging suspicious files, checking extension mismatches, carving embedded artifacts, inspecting PE headers, verifying hash-chained evidence manifests, or inspecting live running Windows processes in RAM, MeowSec lets you investigate safely **without ever modifying, executing, or extracting** the files you inspect.

### Key Highlights
- **Standalone Windows Desktop App (`MeowSec.exe`)** — runs natively in its own window with multi-drive file browsing (`C:\`, `D:\`, `E:\`…), native Windows file dialogs, and zero browser tabs.
- **Cozy Pastel Day Mode & Starlight Night Mode** — switch themes anytime with one click (`Day` / `Night`), complete with retro-98 CRT charts, `Ctrl+K` quick command palette, cozy pastel music-box BGM, and tactile click SFX.
- **Live RAM Inspector (`LIVE_RAM.EXE` / `meowsec ram`)** — read-only live host memory telemetry, top memory consumers chart, searchable active process table, loaded DLL module viewer, and committed virtual memory region inspection.
- **Deep Binary Analysis** — searchable **Strings** block/table explorer with match highlighting, interactive **Shannon Entropy** CRT profile graph + 32-bin histogram + per-block breakdown, **PE Structure** parser, and bounded **File Carver**.
- **Forensic Integrity Suite** — Evidence Manifests, SHA-256 hash-chained **Chain of Custody**, tamper detection, and NTFS **MACB Timelines**, plus a built-in **Demo Case (M17)** with 9 harmless synthetic fixtures so you can try every tool immediately.

### Tech Stack
- **Forensic Core:** C++23 (MSVC x64, CMake, vcpkg), Win32 Toolhelp / PSAPI / VirtualQueryEx, SQLite3, YARA, libarchive, QPDF, Exiv2, MediaInfoLib
- **Desktop App & Bridge:** Electron, React 19, TypeScript, Tailwind CSS v4, Node.js read-only bridge, Web Audio API

> A finding is an **indicator that requires verification**. A finding never
> proves that a file is malicious, and the absence of findings never proves
> that a file is safe.

---

## Interface Preview

### Pastel Day Mode — Command Center (Desktop App)
![MeowSec 98 Pastel Day Mode](docs/images/meowsec-day-desktop.jpg)

### Starlight Night Mode — Command Center
![MeowSec 98 Starlight Night Mode](docs/images/meowsec-night-mode.png)

### Live RAM Telemetry &amp; Process Memory Map — Starlight Night Mode (`LIVE_RAM.EXE`)
![MeowSec 98 Live RAM Inspector](docs/images/meowsec-live-ram-night.jpg)

### Deep Dives — Shannon Entropy Graph &amp; Histogram (Desktop App)
![MeowSec 98 Desktop App Entropy Graph](docs/images/meowsec-entropy-desktop.jpg)

---

## Install MeowSec 98 as a Windows PC App

MeowSec 98 runs as a **standalone Windows Desktop Application (`MeowSec.exe`)** — not a web page.

### Option 1 — 1-Click Download (No Node.js Needed)
1. Open the [**Releases**](https://github.com/bringa41/MeowSec/releases) page and download **`MeowSec-98-Windows-x64.zip`**.
2. Extract the folder and double-click **`MeowSec.exe`**.

### Option 2 — Install from GitHub Source (1-Click Batch Installer)
1. Clone or download this repository:
   ```powershell
   git clone https://github.com/bringa41/MeowSec.git
   cd MeowSec
   ```
2. Double-click **`Install-MeowSec-App.bat`** — it builds **`MeowSec.exe`**, creates a **MeowSec 98** icon on your **Desktop** and **Start Menu**, and launches the standalone Desktop App automatically.

*(Or run manually inside `ui/`: `npm install && npm run desktop:package`)*

---

## 1. What MeowSec does

For one file or for a whole folder, MeowSec:

| Capability | What you get |
| --- | --- |
| **Identification** | the real type of the file from its content (not from its name), the source of that identification and the confidence |
| **Digests** | SHA-256 and MD5, computed by the Windows cryptography provider, streamed in 1 MiB chunks |
| **Metadata** | file system metadata (timestamps, attributes, owner, NTFS ADS) plus image EXIF/IPTC/XMP metadata via deterministic precedence **ExifTool → Exiv2 → built-in** (`meowsec_exiv2_helper.exe`) |
| **Indicators** | the matches of the YARA rules and eleven explainable heuristic rules, each with its severity, its evidence and the reason why it is an indicator |
| **Container & media structure** | read-only archive entry listing (`libarchive`), PDF structural inspection (`meowsec_pdf_helper.exe` / QPDF), and bounded audio/video container & stream metadata (`meowsec_media_helper.exe` / MediaInfoLib) |
| **Integrity** | an evidence manifest, an append-only chain of custody, a verification of the evidence against the manifest and a MACB timeline |
| **Readable text** | the strings of a single file with their exact byte offset, their length and their encoding (ASCII, UTF-8, UTF-16LE, UTF-16BE) - an indicator, never a verdict |
| **Entropy** | the Shannon entropy of a file and of its blocks, in bits per byte - a high entropy proves neither an encryption nor a maliciousness |
| **PE structure** | the headers, the sections, the imports, the exports, the resources, the TLS callbacks, the debug entries and the structural anomalies of a PE file - observations, never a verdict |
| **File carving** | bounded native signature scanning and structural validation for JPEG, PNG, PDF, ZIP, GIF, and BMP (`carve`); scan-only by default, opt-in non-overwriting export into an explicit `--output-dir`, never extracting carved ZIPs |
| **Live RAM inspection** | strictly read-only live host memory telemetry, running processes (PID, PPID, working set, private bytes, threads), loaded DLL modules, and committed virtual memory regions (`ram` / `--pid`) |
| **History** | the SQLite database of the investigation history of the machine |

Everything is reported as JSON on **stdout**; the diagnostic messages go to
**stderr** and the two streams are never mixed.

---

## 2. Forensic safety principles

These are properties of the implementation, not promises:

* **The evidence is never modified.** Every file is opened read-only; the
  digests of the evidence are compared before and after every inspection.
* **Nothing is executed.** An analysed file is never started, never emitted
  to the shell and never rendered.
* **Nothing is extracted.** The archive engine lists the entries of an
  archive, it never unpacks it; the PDF engine reads the structure of a
  document, it never writes a copy of it.
* **The tool reports what it saw, not what it concluded.** A status such as
  `malformed` is a statement about the parser, never a verdict about the
  file.
* **Incomplete work is reported as incomplete.** A missing engine, a limit
  that was reached or a file that could not be read completely appears in the
  report — it is never quietly omitted.

---

## 3. Supported environment

| | |
| --- | --- |
| Operating system | Windows 11 (x64) |
| Runtime | nothing to install — the release is a portable folder |
| Backend build toolchain | Visual Studio 2022 (MSVC x64), C++23, CMake ≥ 3.24, vcpkg manifest |
| GUI (not part of this repository) | Qt 6 |

---

## 4. The portable release

`dist\MeowSec-Release` is a **folder**, not a single executable and not an
installer. Copy it anywhere on Windows and start `meowsec.exe` in it.

```
MeowSec-Release\
  meowsec.exe                  the backend (MIT)
  meowsec_pdf_helper.exe       the helper process of the PDF engine (QPDF, Apache-2.0/MIT)
  meowsec_exiv2_helper.exe     the helper process of the Exiv2 image metadata engine (GPL-2.0-or-later)
  meowsec_media_helper.exe     the helper process of the MediaInfo audio/video engine (BSD-2-Clause)
  *.dll                        20 runtime libraries (17 of the dependencies,
                               3 of the Visual C++ runtime)
  resources\magic\magic.mgc    the database of the file type engine
  resources\yara_rules\*.yar   the YARA rules
  tools\                       the optional external tools (may stay empty)
  logs\                        the log file of the backend (created on the run)
  LICENSES\                    the licence notice of every bundled component (22 files)
  DEPENDENCIES.txt             the inventory of the dependencies
  RELEASE_NOTES.txt            the content and the limits of the package
  README.txt                   the quick start inside the package
  MANIFEST.sha256              the SHA-256 of every file of the package (53 entries)
```

Measured portable release package: **54 files, 33.90 MiB (35,551,225 bytes)**.

The DLLs, the magic database and the YARA rules **must stay next to the
executable**; the Windows loader and MeowSec resolve them relative to
`meowsec.exe`, never relative to the current working directory. See
[`docs/INSTALLATION.md`](docs/INSTALLATION.md).

Every file of the package can be checked against `MANIFEST.sha256` before
the first use — see [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) §2.

---

## 5. Getting started

Open a command prompt **in the folder of the release** and try:

```powershell
meowsec.exe version                      # the version and the compiled features
meowsec.exe deps                         # which optional engines are available
meowsec.exe analyze "C:\Cases\sample.txt"
meowsec.exe batch "C:\Cases\evidence" --max-files 500
meowsec.exe strings "C:\Cases\sample.bin"      # the readable text of one file
meowsec.exe entropy "C:\Cases\sample.bin"      # the entropy of one file
meowsec.exe pe "C:\Cases\sample.exe"           # the structure of one PE file
meowsec.exe carve "C:\Cases\slice.bin"         # scan for embedded files (read-only by default)
meowsec.exe carve "C:\Cases\slice.bin" --export-all --output-dir "C:\Cases\carved"
```

`analyze` and `batch` print the JSON report on stdout. With `--compact` the
document is one line; without it the document is indented.

The complete command line is in
[`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md); a guided tour with real
examples is in [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md).

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | the command completed |
| 1 | internal error |
| 2 | invalid usage (the arguments are wrong) |
| 3 | the target does not exist or could not be analysed |
| 4 | the result is partial (an unfinished scan, or a history database that could not be written) |
| 5 | the report file or the database could not be written |
| 6 | the verification found a discrepancy — a *result*, not a program error |

**Exit code 0 does not mean "the file is safe"** and, for `batch`, it does
not mean that every file was read completely — see
[`docs/LIMITATIONS_AND_SECURITY.md`](docs/LIMITATIONS_AND_SECURITY.md).

---

## 6. Documentation

### Project overview & usage
| If you want to … | Read |
| --- | --- |
| see the architecture, full library inventory, and verification summary | [`docs/RELEASE_REPORT.md`](docs/RELEASE_REPORT.md) |
| use MeowSec step by step | [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) |
| build, package, or deploy the portable folder | [`docs/INSTALLATION.md`](docs/INSTALLATION.md) |
| run the 12-step demonstration walkthrough | [`docs/DEMONSTRATION_GUIDE.md`](docs/DEMONSTRATION_GUIDE.md) |
| understand limits, security boundaries, and known edge cases | [`docs/LIMITATIONS_AND_SECURITY.md`](docs/LIMITATIONS_AND_SECURITY.md) |

### Frontend (Qt 6) integration
| If you want to … | Read |
| --- | --- |
| start integrating the backend with Qt 6 (checklist & deployment layout) | [`docs/INTEGRATION_HANDOFF.md`](docs/INTEGRATION_HANDOFF.md) |
| follow the `QProcess` contract, streams, exit codes, and UI rules | [`docs/QT_INTEGRATION.md`](docs/QT_INTEGRATION.md) |
| look up every JSON document schema | [`docs/API_CONTRACT.md`](docs/API_CONTRACT.md) |
| look up every CLI command, flag, and exit code | [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md) |
| copy working Qt 6 `QProcess` reference code (`meowsec_client.h` + 10 examples) | [`docs/qt_examples/`](docs/qt_examples/) |

---

## 7. Current limitations

The honest list; the details and the reasons are in
[`docs/LIMITATIONS_AND_SECURITY.md`](docs/LIMITATIONS_AND_SECURITY.md).

* The archive engine runs inside the analysis process and has **no time
  limit** of its own. It lists at most **1000 entries** per archive.
* The PDF engine reads documents up to **64 MiB**; it runs in a helper
  process with a hard limit of **30 seconds**.
* The built-in YARA fallback supports only a **subset** of the YARA language.
* **ExifTool is optional and is not part of the release**; metadata precedence
  is **ExifTool → Exiv2 (`meowsec_exiv2_helper.exe`) → built-in**, and the
  report names the active provider in `metadata.provider`.
* **Truncated PDF recovery (F-3)**: QPDF may reconstruct a truncated PDF and
  return `status: "ok"` with warning notes; `ok` means helper inspection
  completed, not structural perfection.
* **Partial files in `batch` (F-5)**: when a file cannot be opened during a
  completed directory walk, `batch` returns exit code `0` while reporting
  `summary.files_partial` and entry `status: "partial"`.
* **File carving (`carve`)** detects contiguous boundaries for six formats only
  (JPEG, PNG, PDF, ZIP, GIF, BMP); fragmented files cannot be reliably
  recovered, PDF `%%EOF` boundaries are heuristic, and carved ZIPs are never
  extracted.
* The Windows access time is **unreliable** on many systems; the timeline
  reports the reliability of every value.
* The **batch report has no size limit** — a large folder produces a large
  document. Use `--max-files`.
* The custody chain is **not a digital signature**: it detects changes
  relative to a trusted checkpoint.
* The ExifTool path, the YARA command line tool, FAT/exFAT time semantics,
  a sanitiser build, and a physically separate clean Windows 11 VM were **not**
  validated in this environment (clean deployment was verified via empty `PATH`
  and PE import inspection).

---

## 8. Building from source

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 `
      -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake `
      -DVCPKG_OVERLAY_PORTS="$PWD/third_party/ports"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The dependencies are pinned in `vcpkg.json` (with Exiv2 0.28.9 resolved from
the scoped overlay in `third_party/ports/exiv2/`). The helper scripts are in
`scripts/`:

| Script | Purpose |
| --- | --- |
| `build.ps1` | configure (with scoped Exiv2 overlay) and build Release |
| `run-tests.ps1` | run the test suites |
| `make-samples.ps1` | regenerate the legacy M0 sample evidence in `samples/evidence/` |
| `make-demo-case.py` | deterministically generate the M17 demonstration dataset in `samples/demo_case/evidence/` |
| `run-demo.py` | run the 12-step professor demonstration workflow against `dist\MeowSec-Release` |
| `package-release.ps1` | build the portable release folder in `dist\MeowSec-Release` |
| `verify-release.py` | verify the release folder (111 checks) |
| `validation/` | the forensic validation matrix (107 rows, sections A–N) |

The verification summary is in
[`docs/RELEASE_REPORT.md`](docs/RELEASE_REPORT.md): **33 suites, 2,693 checks,
100 % passing**, zero compiler/linker warnings in a clean Release build.

---

## 9. Licences

MeowSec itself is provided under the **MIT licence** ([`LICENSE`](LICENSE),
full third-party inventory in [`LICENSES.md`](LICENSES.md)).
The bundled libraries keep their own licences; the notices are in the
`LICENSES` folder of the release and the inventory is in
`DEPENDENCIES.txt`. **The redistribution terms of the bundled Visual C++
runtime have not been confirmed by a legal review** — see the notice
`LICENSES\msvc-runtime.txt` of the package and
[`docs/INSTALLATION.md`](docs/INSTALLATION.md) §9.
