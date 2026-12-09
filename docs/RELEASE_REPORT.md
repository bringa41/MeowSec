# MeowSec — Final Release Report (v0.1.0, M17)

**Project:** MeowSec — Digital Forensics & File Analysis Backend  
**Release Version:** `0.1.0` (kept at `0.1.0` per M17 owner decision)  
**Final Milestone:** M17 — Final Release, Demonstration & Project Completion  
**Report Date:** 2026-12-05  
**Packaged Code Baseline:** `63aa26f93363f7bbcee7c979d23476ba0ed6c7b9` (M16 — binaries and C++ code unchanged in M17)  
**Target Platform:** Windows 11 x64 (`build 26200`), C++23 (`MSVC 19.44.35229.0`, `/std:c++latest`, `__cplusplus == 202404`, Windows SDK `10.0.26100.0`, CMake `4.2.3`)

---

## 1. Executive Summary

MeowSec is a read-only, native C++23 digital forensics and file triage backend for Windows 11. It exposes a deterministic CLI and versioned JSON contract intended both for direct examiner use and for consumption by a separate Qt 6 desktop frontend.

This report documents the completed M0–M17 implementation and release gate:

* **Zero compiler or linker warnings** on a clean Release rebuild (`MSVC 19.44`, `/W4 /permissive-`).
* **33 of 33 CTest suites passing (2,693 of 2,693 checks)** with disposable history-database isolation.
* **Reproducible portable package** (`dist\MeowSec-Release`, gitignored): **54 files**, **35,551,225 bytes (33.90 MiB)**, **53 verified SHA-256 manifest entries**, zero development artifacts, and **byte-identical `MANIFEST.sha256`** across two consecutive runs.
* **111 of 111 deployment checks passing** in `scripts/verify-release.py` (empty `PATH`, own directory, foreign working directory, spaced and Unicode paths, PE import audits, and helper process isolation).
* **107-row Forensic Validation Matrix** (`docs/FORENSIC_VALIDATION_MATRIX.md`): **99 PASS, 6 NOT TESTED** (with explicit reasons), **2 known M9.4-decided FAIL** (`D-03`/F-3 and `H-06`/F-5), **0 BLOCKED**, and zero source evidence modifications.
* **Reproducible 12-step professor demonstration** (`scripts/make-demo-case.py`, `samples/demo_case/evidence/`, `scripts/run-demo.py`, `docs/DEMONSTRATION_GUIDE.md`): **21 of 21 checks passing**, all 9 synthetic fixtures byte-identical before and after execution.

---

## 2. Final Architecture & Component Overview

MeowSec enforces strict separation between core triage, untrusted-parser isolation, and deep-dive single-file examination:

```text
                        ┌──────────────────────────────────────────────┐
                        │           meowsec.exe  (MIT, Qt-free)        │
                        │                                              │
                        │  CLI + JSON Contract (nlohmann::ordered_json)│
                        │  Windows CNG Hashing (SHA-256 / MD5)         │
                        │  File Type ID (libmagic 5.46 + 45 built-in)  │
                        │  YARA (libyara 4.5.5 + MiniYara fallback)    │
                        │  11 Explainable Heuristics + NTFS ADS        │
                        │  Forensic Integrity (manifest/custody/MACB)  │
                        │  SQLite 3.51.2 History + spdlog Audit Log    │
                        │  IFormatInspector: libarchive 3.8.5 (in-proc)│
                        │  IContentInspector: strings, entropy, pe     │
                        │  Carver service: bounded native carving      │
                        └──────┬───────────────┬────────────────┬──────┘
                               │               │                │
                 ProcessRunner │ ProcessRunner │  ProcessRunner │
                 (no shell,    │ (no shell,    │  (no shell,    │
                  hard timeout,│  hard timeout,│   hard timeout,│
                  4 MiB cap)   │  4 MiB cap)   │   4 MiB cap,   │
                               │               │   safe CWD)    │
                               ▼               ▼                ▼
         ┌─────────────────────────┐ ┌────────────────────┐ ┌──────────────────────┐
         │ meowsec_pdf_helper.exe  │ │meowsec_exiv2_helper│ │meowsec_media_helper  │
         │ QPDF 12.3.2             │ │Exiv2 0.28.9        │ │MediaInfoLib 26.01    │
         │ Apache-2.0 AND MIT      │ │GPL-2.0-or-later    │ │BSD-2-Clause          │
         │ 64 MiB cap, 30 s limit  │ │64 MiB cap, 10 s    │ │16 MiB stream budget, │
         │ IFormatInspector (PDF)  │ │IMetadataProvider   │ │64 seeks, 10 s limit  │
         └─────────────────────────┘ └────────────────────┘ │IFormatInspector      │
                                                            └──────────────────────┘
```

### Core Architectural Seams

| Seam / Subsystem | Responsibility | Implemented Providers / Engines |
| --- | --- | --- |
| `IMetadataProvider` (`src/metadata/`) | Deterministic metadata extraction inside `metadata` | `ExifTool` (optional CLI) → `Exiv2` (`meowsec_exiv2_helper.exe`, M13) → `built-in` (PE M12.1, PNG/JPEG/GIF/BMP, PDF) |
| `IFormatInspector` (`src/core/format_inspector.cpp`) | Deep format inspection under `format_extraction` (schema `1.1`) | `libarchive` (read-only archive listing, never extracts), `qpdf` (`meowsec_pdf_helper.exe`), `mediainfo` (`meowsec_media_helper.exe`, M14) |
| `IContentInspector` (`src/core/content_inspector.cpp`) | Configurable single-file deep-dive analyses (never invoked by `batch`) | Native `strings` (M11), native `entropy` (M11), static `pe` (native + `pe-parse` 2.1.1, M12) |
| `Carver` (`src/core/carver.cpp`) | Bounded read-only signature scanning & opt-in export (M15) | Native streaming carver (`carve`, scan-only default, atomic `CREATE_NEW` export) |
| Forensic Integrity (`src/core/{manifest,custody,verifier,timeline}.cpp`) | Evidence intake, tamper-evident hash chain, verification, MACB | `manifest`, `custody`, `custody-verify`, `verify`, `timeline` (M7) |
| Storage & Logging (`src/database/`, `src/core/logging.cpp`) | Local history & diagnostics without polluting `stdout` | Pinned SQLite 3.51.2 (`PRAGMA integrity_check`, `--recover`), header-only `spdlog` 1.17.0 (`logs/meowsec.log`) |

### Forensic Safety Invariants

1. **Read-only evidence access:** No command modifies, executes, loads (`LoadLibrary`), or extracts evidence in place.
2. **Pre-flight helper import verification (`src/platform/pe_imports.cpp`):** Before spawning a helper process, `meowsec.exe` checks its PE import table against local DLLs so a missing runtime DLL yields clean `tool-unavailable` JSON instead of a Windows loader dialog.
3. **Bounded resources:** Every helper enforces hard wall-clock timeouts and stdout caps; carving enforces candidate, per-candidate, total-export, and input-size caps; `MediaInfo_Open_Buffer_*` streams in 64 KiB chunks with a 16 MiB cumulative read budget and 64-seek limit.
4. **Honest status reporting:** Missing optional tools, budget truncations, and partial inspections are reported explicitly rather than silently downgraded to clean results.

---

## 3. Feature Inventory & Supported Formats

### 3.1 CLI Commands (14 Commands + `help`)

| Command | Document Type (`document_type`) | Schema | Summary |
| --- | --- | --- | --- |
| `analyze <file>` | `meowsec-analysis` | `1.1` | Single-file triage: hashes, type, mismatch, metadata, heuristics, YARA, ADS, `format_extraction` |
| `batch <dir>` | `meowsec-batch` | `1.1` | Recursive folder triage, duplicate SHA-256 grouping, `--max-files`; never runs deep-dive commands |
| `strings <file>` | `meowsec-strings` | `1.0` | ASCII, UTF-8, UTF-16LE, UTF-16BE string extraction with offsets and strict bounds (M11) |
| `entropy <file>` | `meowsec-entropy` | `1.0` | Whole-file and block-level Shannon entropy with deterministic sampling (M11) |
| `pe <file>` | `meowsec-pe` | `1.0` | Static PE32/PE32+ headers, sections, imports, exports, resources, TLS/debug/security, Rich header, anomalies (M12) |
| `carve <file>` | `meowsec-carving` | `1.0` | Bounded contiguous signature carving (scan-only default; opt-in `--export`/`--export-all` + `--output-dir`) (M15) |
| `manifest <file>` | `meowsec-manifest` | `1.0` | Intake evidence manifest with SHA-256/MD5, type, attributes, ADS, and MACB timeline (M7) |
| `custody <ledger>` | `meowsec-custody` | `1.0` | Append tamper-evident SHA-256 hash-chained custody event to JSONL ledger (M7) |
| `custody-verify <ledger>` | `meowsec-custody-verify` | `1.0` | Verify ledger genesis, sequence order, links, and optional expected head hash (M7) |
| `verify --manifest <file>` | `meowsec-verify` | `1.0` | Re-verify file size and SHA-256/MD5 against manifest and optional custody checkpoint (M7) |
| `timeline <file>` | `meowsec-timeline` | `1.0` | Windows MACB timestamps (`mtime`, `atime`, `ctime`, `btime`) with source and NTFS reliability notes (M7) |
| `history` | `meowsec-history` | `1.0` | List, clear, or `--recover` damaged local SQLite history database (M1/M7) |
| `deps` | `meowsec-deps` | `1.0` | Honest availability report for all bundled engines, helpers, databases, rules, and optional CLI tools |
| `version` | `meowsec-version` | `1.0` | Version `0.1.0`, schema versions, build info, and 20 feature tags (M0–M15, updated additively in M16) |

### 3.2 Supported Formats & Analysis Engines

| Domain | Engine | Formats / Scope | Read-Only / Safety Boundary |
| --- | --- | --- | --- |
| File Type ID | `libmagic` 5.46 + 45 built-in signatures | PE, ELF, Mach-O, PNG, JPEG, GIF, BMP, TIFF, WebP, PDF, ZIP/TAR/7z/GZIP/BZ2/XZ/RAR, WAV/AVI/MP4/MKV/MP3/FLAC, Office/XML/text | First 64 KiB inspected; `magic.mgc` loaded from memory; extension never overrides magic |
| Cryptographic Hashing | Windows CNG (`bcrypt.dll`) | SHA-256 and MD5 (RFC 1321 verified) | Single streaming pass, 1 MiB chunks |
| Rule Matching | Native `libyara` 4.5.5 + `MiniYara` fallback | All `.yar` files in `resources/yara_rules/` or `--rules` | Compiled once per run; 64 MiB scan cap; syntax errors reported with filename/line |
| Heuristics | Built-in rules (`src/detection/builtin_rules.cpp`) | 11 explainable rules (extension mismatch, double extension, disguised executable, high entropy, `Zone.Identifier` ADS, etc.) | Produces indicators with rationale, never a malware verdict |
| Archives | `libarchive` 3.8.5 (in-process, crypto disabled) | ZIP, TAR, GZIP, BZIP2, XZ, LZ4, ZSTD, 7z, etc. | Lists metadata/flags (`traversal_path`, `absolute_path`, `encrypted`); **never extracts**; 1,000-entry cap |
| PDF Documents | QPDF 12.3.2 (`meowsec_pdf_helper.exe`) | PDF version, page count, encryption, linearization, document info | Isolated process, 64 MiB cap, 30 s timeout, no rendering/extraction |
| Image Metadata | Exiv2 0.28.9 (`meowsec_exiv2_helper.exe`) + built-in (+ optional ExifTool) | JPEG, TIFF, PNG, WebP, etc. (EXIF, GPS, IPTC, XMP) | Isolated GPL-2.0-or-later helper (`FILESYSTEM_ACCESS=OFF`, `CURL=OFF`), 64 MiB cap, 10 s timeout |
| Audio / Video | MediaInfoLib 26.01 (`meowsec_media_helper.exe`) | WAV, AVI, MP4/MOV, MKV, MP3, FLAC, OGG, WebM, etc. | Isolated helper, bounded `MediaInfo_Open_Buffer_*` streaming (16 MiB / 64 seeks), 10 s timeout |
| PE Binaries | Native reader + `pe-parse` 2.1.1 | PE32 / PE32+ headers, sections, imports, exports, resources, TLS/debug/security, Rich header, anomalies | Static byte parsing only; **never loaded or executed** |
| File Carving | Native streaming carver (`src/core/carver.cpp`) | Contiguous JPEG, PNG (CRC-32), PDF (`%%EOF`), ZIP (EOCD + CD), GIF, BMP | Scan-only default; 1,000 candidates / 100 MiB per candidate / 512 MiB total export / 1 GiB input; `CREATE_NEW` non-overwrite; carved ZIPs never extracted |

---

## 4. CLI & Qt 6 Integration Status

MeowSec communicates with any GUI frontend exclusively over process execution (`QProcess`) and versioned UTF-8 JSON on `stdout`:

* **Exit codes:** `0` success, `2` usage/CLI error, `3` target missing/unreadable, `4` partial success (including budget truncation and `carve` `already-exists` collisions), `5` output write error, `6` integrity verification failure (`changed` / broken custody chain).
* **Contract & handoff documentation:**
  * [`docs/API_CONTRACT.md`](API_CONTRACT.md) — JSON schemas (`1.1` for analysis/batch, `1.0` for all other documents)
  * [`docs/CLI_REFERENCE.md`](CLI_REFERENCE.md) — complete flags, defaults, and exit codes
  * [`docs/QT_INTEGRATION.md`](QT_INTEGRATION.md) — `QProcess` recipes, `document_type` routing, defensive parsing, F-3/F-5 handling
  * [`docs/INTEGRATION_HANDOFF.md`](INTEGRATION_HANDOFF.md) — verified backend guarantees and partner checklist (`P1..P15`)
  * [`docs/qt_examples/`](qt_examples/README.md) — `meowsec_client.h` plus 10 consolidated Qt 6 example programs covering single-file analysis, batch progress, history/recovery, manifest/verify/custody, archive/PDF/MediaInfo inspection, error handling, `strings`/`entropy`, `pe`, and `carve`

### Honest Verification Status of the Qt Layer

Qt 6 is **not installed** in this backend build environment, so `docs/qt_examples/` is **source-reviewed rather than compiled against Qt 6**. To close that gap as far as possible without Qt installed, M16 introduced `tests/test_qt_decision_logic.cpp`, a compiled Qt-free C++ CTest suite (**67/67 checks passing**) that executes the exact exit-code classification, `document_type` routing, and defensive JSON parsing logic of `meowsec_client.h` and examples `01..10` against live `meowsec.exe` outputs. Final Qt 6 compilation and UI testing remain with the GUI team (`P1..P15` in `docs/INTEGRATION_HANDOFF.md`).

---

## 5. Dependency & License Inventory

All third-party libraries are pinned in `vcpkg.json` (`x64-windows`, baseline `aa2d37682e3318d93aef87efa7b0e88e81cd3d59`, plus the narrow Exiv2 overlay `third_party/ports/exiv2/`). Every bundled dependency has its license notice in `dist\MeowSec-Release\LICENSES\` (**22 files**).

### 5.1 Bundled Executables (4)

| Executable | License | Role |
| --- | --- | --- |
| `meowsec.exe` | MIT | Main forensics backend (Qt-free; does **not** link QPDF, Exiv2, or MediaInfoLib) |
| `meowsec_pdf_helper.exe` | MIT + QPDF (Apache-2.0 AND MIT) | Isolated PDF metadata/structure inspector |
| `meowsec_exiv2_helper.exe` | GPL-2.0-or-later (effective binary due to Exiv2) | Isolated image EXIF/IPTC/XMP metadata helper |
| `meowsec_media_helper.exe` | MIT + MediaInfoLib (BSD-2-Clause) | Isolated audio/video container/stream inspector |

### 5.2 Dynamically Linked Third-Party DLLs (17) + MSVC CRT (3)

| Library | DLL | Version | License | Loaded By |
| --- | --- | --- | --- | --- |
| libarchive | `archive.dll` | 3.8.5 | BSD-2-Clause | `meowsec.exe` |
| bzip2 | `bz2.dll` | 1.0.8#6 | bzip2-1.0.6 | `archive.dll` |
| Exiv2 | `exiv2.dll` | 0.28.9 | **GPL-2.0-or-later** | `meowsec_exiv2_helper.exe` only |
| libjpeg-turbo | `jpeg62.dll` | 3.1.3 | BSD-3-Clause (IJG/BSD) | `qpdf30.dll` only |
| OpenSSL | `libcrypto-3-x64.dll` | 3.6.1#1 | Apache-2.0 | `meowsec.exe` (via libyara) |
| Expat | `libexpat.dll` | 2.7.4 | MIT | `exiv2.dll` only |
| xz / liblzma | `liblzma.dll` | 5.8.2 | 0BSD | `archive.dll` |
| lz4 | `lz4.dll` | 1.10.0 | BSD-2-Clause | `archive.dll` |
| libmagic | `magic-1.dll` | 5.46#2 | BSD-2-Clause | `meowsec.exe` |
| MediaInfoLib | `mediainfo.dll` | 26.1 (`v26.01`) | BSD-2-Clause | `meowsec_media_helper.exe` only |
| pe-parse | `pe-parse.dll` | 2.1.1 | MIT | `meowsec.exe` |
| QPDF | `qpdf30.dll` | 12.3.2 | Apache-2.0 AND MIT | `meowsec_pdf_helper.exe` only |
| SQLite | `sqlite3.dll` | 3.51.2 | Public domain | `meowsec.exe` |
| tinyxml2 | `tinyxml2.dll` | 11.0.0 | Zlib | `mediainfo.dll` only |
| TRE | `tre.dll` | 0.8.0#6 | BSD-2-Clause | `magic-1.dll` |
| zlib | `zlib1.dll` | 1.3.1 | Zlib | `archive.dll`, `qpdf30.dll`, `exiv2.dll`, `mediainfo.dll` |
| zstd | `zstd.dll` | 1.5.7 | BSD-3-Clause | `archive.dll` |
| Microsoft Visual C++ Runtime | `MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll` | 14.44.35112 | Microsoft Visual Studio redistribution terms | All 4 executables & DLLs |

### 5.3 Statically Linked / Header-Only Dependencies (5)

| Library | Version | License | Linkage |
| --- | --- | --- | --- |
| `libyara` | 4.5.5 | BSD-3-Clause | Statically linked into `meowsec.exe` |
| `nlohmann-json` | 3.12.0 | MIT | Header-only (`meowsec.exe` & helpers) |
| `spdlog` | 1.17.0 | MIT | Header-only (`std::format`, `fmt` feature off) |
| `inih` | 62 | BSD-3-Clause | Statically linked into `exiv2.dll` |
| `ZenLib` | 0.4.41 | Zlib | Statically linked into `mediainfo.dll` |

### 5.4 Explicit Licensing Notes

* **Exiv2 (`GPL-2.0-or-later`) Process Isolation:** Exiv2 0.28.9 is built via the scoped overlay port `third_party/ports/exiv2/` (`FILESYSTEM_ACCESS=OFF`, `CURL=OFF`, `WEBREADY=OFF`, `VIDEO=OFF`) and linked **only** into `meowsec_exiv2_helper.exe`. PE import-table verification in `test_exiv2_provider` and `verify-release.py` proves `meowsec.exe` does not import `exiv2.dll` or `libexpat.dll`, keeping `meowsec.exe` MIT-licensed. Distributing `meowsec_exiv2_helper.exe` and `exiv2.dll` carries GPL-2.0-or-later source-availability obligations for that helper component (complete notice in `LICENSES/exiv2.txt`).
* **Microsoft Visual C++ Runtime (`LICENSES/msvc-runtime.txt`):** Three VC++ CRT DLLs (`14.44.35112`) are staged in the portable folder so the package can run without a separate redistributable installer. As documented in `LICENSES/msvc-runtime.txt`, the releasing party must verify compliance with Microsoft Visual Studio redistribution terms before external distribution.

---

## 6. Build, Packaging & Reproducibility

### 6.1 Build & Package Commands

```powershell
# 1. Configure and build Release (automated wrapper)
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1

# Equivalent direct CMake invocation:
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 `
      -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake `
      -DVCPKG_OVERLAY_PORTS="$PWD/third_party/ports"
cmake --build build --config Release --clean-first -- /m

# 2. Run the full CTest suite (uses disposable MEOWSEC_HISTORY_DB)
ctest --test-dir build -C Release --output-on-failure -V

# 3. Generate the portable release package (dist/ remains gitignored)
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\package-release.ps1 -SkipBuild

# 4. Verify the portable package deployment and checksums
python scripts\verify-release.py dist\MeowSec-Release
```

### 6.2 Measured Portable Package & Reproducibility Proof

`dist/` remains gitignored per M17 owner decision #3. Two consecutive invocations of `scripts/package-release.ps1 -SkipBuild` on the clean Release build produced the following measured results:

| Measurement | Actual Value |
| --- | --- |
| Output directory | `dist\MeowSec-Release` |
| Version / Source commit stamped | `0.1.0` / `63aa26f93363f7bbcee7c979d23476ba0ed6c7b9` |
| Total files | **54** (4 EXEs, 20 DLLs, 1 `magic.mgc`, 2 `.yar` rules, 22 license notices, 4 docs/metadata files, 1 `MANIFEST.sha256`) |
| Total size | **35,551,225 bytes (33.90 MiB)** (accepted by owner in M16 per R-8) |
| Checksummed manifest entries | **53** (`MANIFEST.sha256` covers every packaged file except itself) |
| Development artifacts (`.pdb`, `.lib`, `.exp`, `.h`) | **0** |
| Run 1 `MANIFEST.sha256` SHA-256 | `E1702AE29C8072CF656DCFB8A9185F617C80CC1F05FE478A29CEF16745762B89` |
| Run 2 `MANIFEST.sha256` SHA-256 | `E1702AE29C8072CF656DCFB8A9185F617C80CC1F05FE478A29CEF16745762B89` |
| Byte-identical reproducibility | **Verified (`Identical = True`)** |

---

## 7. Measured Verification & Validation Results

Every figure below comes directly from actual command executions on the Release build and `dist\MeowSec-Release`:

| Gate | Command | Result | Key Evidence |
| --- | --- | --- | --- |
| Clean Release Build | `cmake --build build --config Release --clean-first -- /m` | **PASS** (exit `0`) | **0 compiler warnings**, **0 linker warnings** |
| Unit & Integration Tests | `ctest --test-dir build -C Release --output-on-failure -V` | **PASS** (exit `0`) | **33 / 33 suites passed**, **2,693 / 2,693 checks**, 26.22 s |
| Portable Package Verification | `python scripts\verify-release.py dist\MeowSec-Release` | **PASS** (exit `0`) | **111 / 111 checks passed**, 0 failed (empty `PATH`, foreign CWD, spaced/Unicode paths, PE import table checks, helper isolation) |
| Forensic Validation Matrix (M16) | `python scripts\validation\run_validation.py dist\MeowSec-Release` | **99 PASS / 6 NOT TESTED / 2 known FAIL** | 107 total rows; 22/22 M11–M15 rows PASS; 0 BLOCKED; `fixtures_changed_during_the_run == []`; 2 FAILs are owner-retained F-3 (`D-03`) and F-5 (`H-06`) |
| Demo Dataset Determinism | `python scripts\make-demo-case.py` (2 consecutive runs) | **PASS** (exit `0`) | All 9 synthetic fixtures (25,524 bytes) **byte-identical across runs** |
| Professor Demo Walkthrough | `python scripts\run-demo.py --package dist\MeowSec-Release` | **PASS** (exit `0`) | **21 / 21 checks passed** across all 12 workflow steps; 9/9 source fixtures byte-identical pre/post; 0 ZIP files extracted; `already-exists` exit `4` verified; disposable `MEOWSEC_HISTORY_DB` isolated |

---

## 8. Synthetic Demonstration Dataset & 12-Step Walkthrough

Per M17 owner decision #1, both the deterministic generator ([`scripts/make-demo-case.py`](../scripts/make-demo-case.py)) and the 9 harmless synthetic fixtures under `samples/demo_case/evidence/` are committed to the repository, while legacy `samples/evidence/` remains completely untouched.

| Fixture (`samples/demo_case/evidence/...`) | Size (B) | SHA-256 | Demonstrated Capability |
| --- | ---: | --- | --- |
| `readme_intake.txt` | 165 | `b968a0bcbf9352bec6633e1636610eab499c1d57b22924f530f8e6e551ac90b7` | Hashing, YARA (`MeowSec_Demo_Text_Marker`), MACB timeline |
| `subfolder/copy_readme.txt` | 165 | `b968a0bcbf9352bec6633e1636610eab499c1d57b22924f530f8e6e551ac90b7` | `batch` SHA-256 duplicate grouping |
| `receipt_scan.jpg` | 69 | `2e9b06dc5a4dec84a3eb3124553ec93ca27c78221e64ab2177d0f1412cfcb20` | PNG disguised as `.jpg` (`MS-EXT-001` extension mismatch) |
| `camera_evidence.jpg` | 373 | `299bfabe09be6afada3dcb9b93e7b9d6adaae4feeea882dd7be45e977f847166` | Isolated Exiv2 helper (EXIF `MeowCam` / `Forensic-1` + GPS) |
| `voice_memo.wav` | 17,684 | `961014b96a1b8d275e1431e592f08447541aca38278b2a4cd6dba5b298fcf37b` | Isolated MediaInfoLib helper (PCM WAV audio stream) |
| `case_bundle.zip` | 321 | `b0fdf2ad7a1c857fc3a6fa97cadf028fc93ffc225b86253281e6d279049fabf4` | Read-only libarchive inspection (`traversal_path: true`, zero extraction) |
| `statement.pdf` | 606 | `03555c207181f5fc866735d35edcd292d3053ce86360bd09527dd916a67aa1ef` | Isolated QPDF helper (1-page synthetic PDF) |
| `utility_stub.bin` | 1,024 | `7b3c3823032e8010864503ebe07ff17e5adfccb2649160a4be1902cac6ad6636` | Static `pe` deep dive (`PE32`, `0x014C`) + M12.1 built-in `PE.Machine` |
| `memory_slice.bin` | 5,117 | `aa90f77d054a0ddb7198bd71df2590d5e6f4c2e483421cb236036fd60660bb45` | `strings` (ASCII + UTF-16LE), `entropy`, and `carve` (embedded PNG, ZIP, PDF; non-overwrite protection) |

Full presenter instructions and commands are in [`docs/DEMONSTRATION_GUIDE.md`](DEMONSTRATION_GUIDE.md), automated end-to-end by [`scripts/run-demo.py`](../scripts/run-demo.py).

---

## 9. Known Limitations, Security Boundaries & Honest Gaps

All known limitations are documented consistently across [`docs/LIMITATIONS_AND_SECURITY.md`](LIMITATIONS_AND_SECURITY.md), [`docs/CLI_REFERENCE.md`](CLI_REFERENCE.md), and [`docs/QT_INTEGRATION.md`](QT_INTEGRATION.md):

1. **Retained Matrix Finding F-3 (`D-03`) — Truncated PDF recovery:** QPDF can reconstruct a damaged/truncated PDF and return `status: "ok"` accompanied by parser warning notes. Per M9.4 owner decision, this behaviour is retained intentionally: `status: "ok"` means helper inspection completed, not that the PDF is structurally spotless.
2. **Retained Matrix Finding F-5 (`H-06`) — `batch` exit code with locked/unreadable files:** When a directory walk completes but an individual file cannot be read, `batch` returns exit code `0` and records the file in `summary.files_partial` / `summary.files_failed` and entry `status`. Per M9.4 owner decision, this behaviour is retained intentionally; consumers must inspect the JSON summary rather than relying solely on exit code `0`.
3. **Physically separate clean Windows 11 machine — NOT YET TESTED:** Deployment independence was verified on the build host via empty-`PATH` execution, foreign working directories, bundled VC++ runtime DLLs, and PE import-table audits (`verify-release.py`, 111/111 checks). Execution on a physically separate, fresh Windows 11 installation without Visual Studio installed has **not** yet been performed and should be checked before external redistribution.
4. **Qt 6 GUI not compiled in this environment:** Qt 6 is not installed on the backend build machine. Examples `docs/qt_examples/example_01..10` are source-reviewed, while their decision and parsing logic is verified live in `test_qt_decision_logic` (67/67 checks).
5. **Carving scope and limitations:** `carve` detects contiguous byte sequences for 6 formats only (JPEG, PNG, PDF, ZIP, GIF, BMP). Fragmented files cannot be reliably recovered, PDF `%%EOF` termination is heuristic (may stop early on incremental updates), carved ZIPs are exported raw and never extracted, and scan-only is the default.
6. **Indicators are not verdicts:** YARA matches, heuristic alerts (`MS-EXT-001`, etc.), entropy values, strings, and PE anomalies are explainable triage indicators requiring human verification; absence of findings never proves a file is benign.
7. **Custody chain boundary:** The JSONL custody ledger provides SHA-256 hash-chaining tamper detection relative to an externally held checkpoint hash; it is not a public-key digital signature or RFC 3161 trusted timestamp.
8. **Environment-dependent items explicitly marked `NOT TESTED`:** Optional ExifTool CLI and YARA CLI binaries (not installed here; Exiv2/built-in and native `libyara` are active), separate no-libyara fallback build (`B-07..B-09`, owner decision #4), QPDF-generated >30 s timeout / encrypted PDFs (`D-10`, `D-11`; covered at unit level in `test_pdf_inspector`), FAT/exFAT timestamp semantics (`F-03`), and MSVC AddressSanitizer runs.

---

## 10. Release Verdict

**APPROVED FOR PROJECT COMPLETION & DEMONSTRATION (v0.1.0, M17).**

All M0–M17 backend milestones, automated test suites (33/33, 2,693 checks), reproducible packaging checks (54 files, 33.90 MiB, identical `MANIFEST.sha256`), deployment checks (111/111), Qt handoff logic verification (67/67), and the 12-step professor demonstration (21/21 checks, zero evidence modification) have been executed and verified. Known limitations (F-3, F-5, carving boundaries, Qt 6 partner compilation, and clean-VM verification) are explicitly documented with zero hidden gaps.
